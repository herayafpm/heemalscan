//go:build linux && (amd64 || arm64)

package agentclient

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/pem"
	"errors"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/herayafpm/heemalscan/internal/agentlink"
	"golang.org/x/crypto/ssh"
)

func startGitSSHFixture(t *testing.T, fixture gitTestRepo) (string, string, string) {
	t.Helper()
	_, hostPrivate, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	hostSigner, err := ssh.NewSignerFromKey(hostPrivate)
	if err != nil {
		t.Fatal(err)
	}
	_, clientPrivate, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	clientBlock, err := ssh.MarshalPrivateKey(clientPrivate, "fixture")
	if err != nil {
		t.Fatal(err)
	}
	clientSecret := string(pem.EncodeToMemory(clientBlock))
	clientSigner, err := ssh.NewSignerFromKey(clientPrivate)
	if err != nil {
		t.Fatal(err)
	}
	serverConfig := &ssh.ServerConfig{
		PublicKeyCallback: func(conn ssh.ConnMetadata, key ssh.PublicKey) (*ssh.Permissions, error) {
			if conn.User() != "git" || !bytes.Equal(key.Marshal(), clientSigner.PublicKey().Marshal()) {
				return nil, errors.New("denied")
			}
			return nil, nil
		},
	}
	serverConfig.AddHostKey(hostSigner)
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = listener.Close() })
	go func() {
		for {
			conn, err := listener.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				serverConn, channels, requests, err := ssh.NewServerConn(conn, serverConfig)
				if err != nil {
					return
				}
				defer serverConn.Close()
				go ssh.DiscardRequests(requests)
				for incoming := range channels {
					if incoming.ChannelType() != "session" {
						_ = incoming.Reject(ssh.UnknownChannelType, "only session channels are supported")
						continue
					}
					channel, channelRequests, err := incoming.Accept()
					if err != nil {
						continue
					}
					go func(channel ssh.Channel, requests <-chan *ssh.Request) {
						defer channel.Close()
						for request := range requests {
							if request.Type != "exec" {
								_ = request.Reply(false, nil)
								continue
							}
							var payload struct{ Command string }
							if ssh.Unmarshal(request.Payload, &payload) != nil {
								_ = request.Reply(false, nil)
								continue
							}
							raw := strings.TrimSpace(strings.TrimPrefix(payload.Command, "git-upload-pack"))
							raw = strings.TrimPrefix(raw, " ")
							raw = strings.Trim(raw, "'")
							relative := strings.TrimPrefix(raw, "/")
							if relative == "" || strings.Contains(relative, "..") || filepath.IsAbs(relative) {
								_ = request.Reply(false, nil)
								continue
							}
							repository := filepath.Join(fixture.root, filepath.FromSlash(relative))
							if info, err := os.Stat(repository); err != nil || !info.IsDir() {
								_ = request.Reply(false, nil)
								continue
							}
							if err := request.Reply(true, nil); err != nil {
								continue
							}
							command := exec.Command("git-upload-pack", repository)
							command.Env = append(os.Environ(), "GIT_CONFIG_NOSYSTEM=1", "GIT_CONFIG_GLOBAL=/dev/null")
							command.Stdin = channel
							command.Stdout = channel
							command.Stderr = channel.Stderr()
							err := command.Run()
							status := uint32(0)
							if err != nil {
								status = 1
							}
							_, _ = channel.SendRequest("exit-status", false, ssh.Marshal(struct{ Status uint32 }{status}))
							return
						}
					}(channel, channelRequests)
				}
			}(conn)
		}
	}()
	address := listener.Addr().(*net.TCPAddr)
	host, _, _ := net.SplitHostPort(listener.Addr().String())
	knownHosts := filepath.Join(fixture.root, "known_hosts")
	line := fmt.Sprintf("[%s]:%d %s", host, address.Port, strings.TrimSpace(string(ssh.MarshalAuthorizedKey(hostSigner.PublicKey()))))
	if err := os.WriteFile(knownHosts, []byte(line+"\n"), 0600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("HEEMALSCAN_GIT_KNOWN_HOSTS", knownHosts)
	return fmt.Sprintf("ssh://git@%s:%d/repo.git", host, address.Port), clientSecret, line + "\n"
}

func TestCloneGitRepositorySSH(t *testing.T) {
	if _, err := exec.LookPath("ssh"); err != nil {
		t.Skip("OpenSSH client unavailable")
	}
	fixture := buildGitTestRepo(t)
	url, secret, knownHosts := startGitSSHFixture(t, fixture)
	t.Setenv("HEEMALSCAN_GIT_KNOWN_HOSTS", "")
	scanner := &Scanner{}
	checkout, commit, cleanup, err := scanner.cloneGitRepository(context.Background(), agentlink.GitScanLease{
		URL: url, Ref: "main", CredentialKind: "ssh_key", Secret: secret,
		KnownHosts: knownHosts, AllowPrivate: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer cleanup()
	if commit != fixture.head {
		t.Fatalf("commit = %q, want %q", commit, fixture.head)
	}
	if _, err := os.Stat(filepath.Join(checkout, "second.php")); err != nil {
		t.Fatalf("SSH clone tree is incomplete: %v", err)
	}
	if _, err := os.Stat(filepath.Join(checkout, "removed.php")); !os.IsNotExist(err) {
		t.Fatalf("deleted file present in head checkout: %v", err)
	}
}
