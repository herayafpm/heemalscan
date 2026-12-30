package main

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/herayafpm/heemalscan/internal/agents"
	"github.com/herayafpm/heemalscan/internal/maintenance"
	"github.com/herayafpm/heemalscan/internal/server"
	"github.com/herayafpm/heemalscan/web"
)

type workers struct {
	done []chan struct{}
}

func (w *workers) wait(stop context.CancelFunc) {
	stop()
	for _, done := range w.done {
		<-done
	}
}

func serve(opts *options, gate *maintenance.Gate, svc *services, certificates []tls.Certificate, authority *agents.Authority) error {
	listener, err := net.Listen("tcp", opts.address)
	if err != nil {
		return err
	}
	defer listener.Close()
	srv := &http.Server{
		Handler: gate.Wrap(server.New(web.Files(), server.Dependencies{
			Auth: svc.auth, Configuration: svc.configuration, Agents: svc.agents, Jobs: svc.jobs, Targets: svc.targets,
			Uploads: svc.uploads, Containment: svc.containment, Advisories: svc.advisories, Vulnerabilities: svc.vulnerabilities,
			Licenses: svc.licenses, Packages: svc.packages, Notifications: svc.notifications,
			GitRepositories: svc.gitRepositories,
		}), false), ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout: 15 * time.Second, WriteTimeout: 30 * time.Second, IdleTimeout: 60 * time.Second,
		MaxHeaderBytes: 1 << 20,
		TLSConfig:      &tls.Config{MinVersion: tls.VersionTLS12, Certificates: certificates},
	}
	defer srv.Close()
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	start := func(work func()) {
		if gate.WaitActive(ctx) {
			work()
		}
	}
	var running workers
	if svc.auth != nil {
		go start(func() { pruneAuth(ctx, svc.auth) })
	}
	if svc.licenses != nil {
		done := make(chan struct{})
		running.done = append(running.done, done)
		go func() {
			defer close(done)
			start(func() {
				svc.licenses.Run(ctx, func(err error) { slog.Warn("pemeriksaan lisensi tertunda", "error", err) })
			})
		}()
	}
	if svc.jobs != nil {
		go start(func() { maintainJobs(ctx, svc.jobs) })
	}
	if svc.notifications != nil {
		done := make(chan struct{})
		running.done = append(running.done, done)
		go func() {
			defer close(done)
			start(func() {
				svc.notifications.Run(ctx, func(err error) { slog.Warn("notifikasi keluar tertunda", "error", err) })
			})
		}()
	}
	if svc.retention != nil {
		done := make(chan struct{})
		running.done = append(running.done, done)
		go func() { defer close(done); start(func() { maintainRetention(ctx, svc.retention, gate) }) }()
	}
	if svc.advisories != nil && opts.advisoryOnline {
		done := make(chan struct{})
		running.done = append(running.done, done)
		go func() {
			defer close(done)
			start(func() {
				svc.advisories.Run(ctx, func(err error) { slog.Warn("pembaruan advisori tertunda", "error", err) })
			})
		}()
	}
	if svc.vulnerabilities != nil {
		done := make(chan struct{})
		running.done = append(running.done, done)
		go func() {
			defer close(done)
			start(func() {
				svc.vulnerabilities.Run(ctx, func(err error) { slog.Warn("pencocokan kerentanan tertunda", "error", err) })
			})
		}()
	}
	if svc.uploads != nil {
		done := make(chan struct{})
		running.done = append(running.done, done)
		go func() { defer close(done); start(func() { maintainUploads(ctx, svc.uploads, gate) }) }()
	}
	if svc.gitRepositories != nil {
		done := make(chan struct{})
		running.done = append(running.done, done)
		go func() { defer close(done); start(func() { maintainGitSchedules(ctx, svc.gitRepositories, gate) }) }()
	}
	defer running.wait(stop)
	done := make(chan error, 2)
	var agentServer *http.Server
	if svc.agents != nil {
		connection, err := net.Listen("tcp", opts.agentListen)
		if err != nil {
			return err
		}
		defer connection.Close()
		agentServer = &http.Server{
			Handler:           gate.Wrap(server.NewGitAgentHandler(svc.auth, svc.agents, svc.jobs, svc.targets, svc.containment, svc.packages, svc.gitRepositories), true),
			ReadHeaderTimeout: 5 * time.Second, ReadTimeout: 15 * time.Second,
			WriteTimeout: 30 * time.Second, IdleTimeout: 60 * time.Second, MaxHeaderBytes: 32 * 1024,
			TLSConfig: &tls.Config{
				MinVersion: tls.VersionTLS12, Certificates: certificates, ClientCAs: authority.ClientRoots(),
				ClientAuth: tls.VerifyClientCertIfGiven, SessionTicketsDisabled: true,
			},
		}
		defer agentServer.Close()
		go func() { done <- agentServer.ServeTLS(connection, "", "") }()
		fmt.Fprintf(os.Stdout, "HeemalScan agent: https://%s\n", connection.Addr())
	}
	scheme := "http"
	if len(certificates) > 0 {
		scheme = "https"
		go func() { done <- srv.ServeTLS(listener, "", "") }()
	} else {
		go func() { done <- srv.Serve(listener) }()
	}
	fmt.Fprintf(os.Stdout, "HeemalScan: %s://%s\n", scheme, listener.Addr())
	select {
	case err := <-done:
		if errors.Is(err, http.ErrServerClosed) {
			return nil
		}
		return err
	case <-ctx.Done():
		shutdownContext, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		var agentErr error
		if agentServer != nil {
			agentErr = agentServer.Shutdown(shutdownContext)
		}
		if err := srv.Shutdown(shutdownContext); err != nil {
			_ = srv.Close()
			return err
		}
		return agentErr
	}
}
