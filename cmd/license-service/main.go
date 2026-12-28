package main

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/herayafpm/heemalscan/internal/buildinfo"
	"github.com/herayafpm/heemalscan/internal/licensing/issuer"
)

func main() {
	if err := run(); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}

func run() error {
	address := flag.String("listen", "127.0.0.1:8443", "Alamat listener HTTPS penerbit")
	cert := flag.String("tls-cert", "", "Sertifikat TLS PEM")
	key := flag.String("tls-key", "", "Private key TLS PEM")
	path := flag.String("registry", "", "Registri SQLite penerbit")
	version := flag.Bool("version", false, "Cetak versi executable")
	flag.Parse()
	if *version {
		return json.NewEncoder(os.Stdout).Encode(buildinfo.Current())
	}
	if flag.NArg() != 0 || *cert == "" || *key == "" || *path == "" {
		return errors.New("tetapkan --registry, --tls-cert dan --tls-key")
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	startup, cancel := context.WithTimeout(ctx, 10*time.Second)
	registry, err := issuer.Open(startup, *path, false)
	cancel()
	if err != nil {
		return err
	}
	defer registry.Close()
	service := &http.Server{Addr: *address, Handler: issuer.Handler(registry), ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout: 8 * time.Second, WriteTimeout: 10 * time.Second, IdleTimeout: 30 * time.Second, MaxHeaderBytes: 16 << 10,
		TLSConfig: &tls.Config{MinVersion: tls.VersionTLS12}}
	defer service.Close()
	go func() {
		<-ctx.Done()
		shutdown, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = service.Shutdown(shutdown)
	}()
	err = service.ListenAndServeTLS(*cert, *key)
	if errors.Is(err, http.ErrServerClosed) {
		return nil
	}
	return err
}
