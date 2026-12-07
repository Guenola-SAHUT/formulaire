package main

import (
	"context"
	"errors"
	"io"
	"log"
	"net"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"
)

func main() {
	logger := log.New(os.Stderr, "", log.LstdFlags|log.LUTC)
	settings, err := readConfiguration()
	if err != nil {
		logger.Fatal(err)
	}
	if len(settings.trustedProxies) == 0 {
		logger.Print("warning: TRUSTED_PROXIES is empty. Rate limits use the direct peer address.")
	}
	if settings.turnstileSecret == "" {
		logger.Print("warning: TURNSTILE_SECRET is empty. Turnstile verification is disabled.")
	}
	server := &http.Server{
		Addr:              settings.listenAddress,
		Handler:           newServer(settings, logger),
		ErrorLog:          log.New(io.Discard, "", 0),
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       10 * time.Second,
		WriteTimeout:      30 * time.Second,
		IdleTimeout:       30 * time.Second,
		MaxHeaderBytes:    16 * 1024,
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	stopped := make(chan error, 1)
	go func() { stopped <- server.ListenAndServe() }()

	select {
	case err := <-stopped:
		if !errors.Is(err, http.ErrServerClosed) {
			logger.Fatalf("listen_failed: %s", listenError(err))
		}
	case <-ctx.Done():
		shutdown, cancel := context.WithTimeout(context.Background(), 20*time.Second)
		defer cancel()
		if err := server.Shutdown(shutdown); err != nil {
			logger.Print("shutdown_failed")
		}
	}
}

// The original error can contain the configured listen address.
func listenError(err error) string {
	var systemError syscall.Errno
	var addressError *net.AddrError
	var lookupError *net.DNSError
	switch {
	case errors.As(err, &systemError):
		return systemError.Error()
	case errors.As(err, &addressError):
		return "invalid listen address"
	case errors.As(err, &lookupError):
		return "listen hostname lookup failed"
	default:
		return "could not start HTTP server"
	}
}
