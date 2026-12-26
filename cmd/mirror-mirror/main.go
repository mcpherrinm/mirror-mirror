package main

import (
	"context"
	"flag"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"golang.org/x/sync/errgroup"
	"mcpherrin.ca/mirror-mirror/config"
	"mcpherrin.ca/mirror-mirror/mirror"
	"mcpherrin.ca/mirror-mirror/multireader"
	"mcpherrin.ca/mirror-mirror/push"
	"mcpherrin.ca/mirror-mirror/server"
	"mcpherrin.ca/mirror-mirror/storage"
)

func main() {
	configPath := flag.String("config", "config.json", "path to config file")
	flag.Parse()

	logger := slog.New(slog.NewJSONHandler(os.Stdout, nil))

	logger.Info("loading config", "config", *configPath)

	cfgBytes, err := os.ReadFile(*configPath)
	if err != nil {
		logger.Error("reading config", "error", err)
		os.Exit(2)
	}
	cfg, err := config.ParseConfig(cfgBytes)
	if err != nil {
		logger.Error("parsing config", "error", err)
		os.Exit(2)
	}
	logger.Info("config", "config", cfg)

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	if err := run(ctx, cfg, logger); err != nil {
		logger.Error("running", "error", err)
		os.Exit(1)
	}
	logger.Info("stopped")
}

// run mirrors and serves every log in the config until the context is cancelled.
func run(ctx context.Context, cfg *config.Config, logger *slog.Logger) error {
	store := storage.New(cfg.DataDir)
	janitor := storage.NewJanitor(store, logger)
	logs, err := cfg.ResolveLogs()
	if err != nil {
		return err
	}
	mirrors, err := newMirrors(cfg, logs, store, janitor, logger)
	if err != nil {
		return err
	}

	group, ctx := errgroup.WithContext(ctx)
	if cfg.ListenAddr != "" {
		// Listen before starting anything else, as it's the most likely to fail.
		listener, err := net.Listen("tcp", cfg.ListenAddr)
		if err != nil {
			return err
		}
		logger.Info("serving", "addr", listener.Addr().String())
		group.Go(func() error { return serve(ctx, listener, server.New(store, mirrors, logger)) })
	}
	group.Go(func() error {
		janitor.Run(ctx)
		return nil
	})
	for _, m := range mirrors {
		group.Go(func() error {
			m.Run(ctx, time.Duration(cfg.PollSeconds)*time.Second)
			return nil
		})
	}
	for _, p := range newPushers(cfg, logs, store, logger) {
		group.Go(func() error {
			p.Run(ctx, time.Duration(cfg.PollSeconds)*time.Second, time.Duration(cfg.PushDelaySeconds)*time.Second)
			return nil
		})
	}
	return group.Wait()
}

// serve serves HTTP until the context is cancelled, and then gives requests a
// few seconds to finish.
func serve(ctx context.Context, listener net.Listener, handler http.Handler) error {
	srv := &http.Server{
		Handler:           handler,
		ReadHeaderTimeout: 10 * time.Second,
		WriteTimeout:      time.Minute,
		IdleTimeout:       2 * time.Minute,
	}
	stopped := make(chan struct{})
	stop := context.AfterFunc(ctx, func() {
		defer close(stopped)
		ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
		defer cancel()
		if srv.Shutdown(ctx) != nil {
			srv.Close()
		}
	})
	err := srv.Serve(listener)
	if !stop() {
		<-stopped
		return nil
	}
	return fmt.Errorf("serving HTTP: %w", err)
}

// newMirrors creates a Mirror for each of the logs. They share a Source for each
// mirror that they read from, and an HTTP client for each issuer.
func newMirrors(cfg *config.Config, logs []config.Log, store *storage.Storage, janitor *storage.Janitor, logger *slog.Logger) ([]*mirror.Mirror, error) {
	mirrorSources := make(map[*config.LogMirror]*multireader.Source)
	issuerClients := make(map[string]*http.Client) // by the issuer's name
	var mirrors []*mirror.Mirror
	for _, l := range logs {
		var sources []*multireader.Source
		if l.URL != "" {
			issuer := l.Verifier.Name()
			if issuerClients[issuer] == nil {
				issuerClients[issuer] = multireader.NewHTTPClient()
			}
			source, err := multireader.NewLogSource(issuer, l.URL, issuerClients[issuer], cfg.UserAgent)
			if err != nil {
				return nil, err
			}
			sources = append(sources, source)
		}
		for _, m := range l.Mirrors {
			if mirrorSources[m] == nil {
				source, err := multireader.NewMirrorSource(m.Verifier, m.URL, multireader.NewHTTPClient(), cfg.UserAgent)
				if err != nil {
					return nil, err
				}
				mirrorSources[m] = source
			}
			sources = append(sources, mirrorSources[m])
		}

		reader := multireader.NewMultiReader(l.Origin, l.Verifier, sources, store, logger)
		m, err := mirror.New(reader, store, janitor, logger)
		if err != nil {
			return nil, fmt.Errorf("log %q: %w", l.Origin, err)
		}
		mirrors = append(mirrors, m)
	}
	return mirrors, nil
}

// newPushers creates a Pusher for each mirror that each of the logs is pushed to.
func newPushers(cfg *config.Config, logs []config.Log, store *storage.Storage, logger *slog.Logger) []*push.Pusher {
	mirrors := make(map[*config.LogMirror]*push.Mirror)
	var pushers []*push.Pusher
	for _, l := range logs {
		for _, m := range l.PushMirrors {
			if mirrors[m] == nil {
				mirrors[m] = push.NewMirror(m.Verifier, m.URL, m.SubmissionURL, cfg.UserAgent)
			}
			pushers = append(pushers, push.New(l.Origin, l.Verifier, store, mirrors[m], logger))
		}
	}
	return pushers
}
