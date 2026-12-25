package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"sync"
	"syscall"
	"time"

	"mcpherrin.ca/mirror-mirror/config"
	"mcpherrin.ca/mirror-mirror/mirror"
	"mcpherrin.ca/mirror-mirror/multireader"
	"mcpherrin.ca/mirror-mirror/storage"
)

func main() {
	logger := slog.New(slog.NewJSONHandler(os.Stdout, nil))

	fs := flag.NewFlagSet(os.Args[0], flag.ContinueOnError)
	configPath := fs.String("config", "config.json", "path to config file")
	err := fs.Parse(os.Args[1:])
	if err != nil {
		if errors.Is(err, flag.ErrHelp) {
			// The flag package has already printed the help text to stderr
			os.Exit(0)
		}
		logger.Error("parsing flags", "error", err)
		os.Exit(2)
	}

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
		logger.Error("starting", "error", err)
		os.Exit(1)
	}
	logger.Info("stopped")
}

// run mirrors every log in the config until the context is cancelled.
func run(ctx context.Context, cfg *config.Config, logger *slog.Logger) error {
	store := storage.New(cfg.DataDir)
	janitor := storage.NewJanitor(store, logger)
	mirrors, err := newMirrors(cfg, store, janitor, logger)
	if err != nil {
		return err
	}
	var wg sync.WaitGroup
	wg.Go(func() { janitor.Run(ctx) })
	for _, m := range mirrors {
		wg.Go(func() { m.Run(ctx, time.Duration(cfg.PollSeconds)*time.Second) })
	}
	wg.Wait()
	return nil
}

// newMirrors creates a Mirror for every log in the config. They share a Source
// for each mirror that they read from, and an HTTP client for each issuer.
func newMirrors(cfg *config.Config, store *storage.Storage, janitor *storage.Janitor, logger *slog.Logger) ([]*mirror.Mirror, error) {
	logs, err := cfg.ResolveLogs()
	if err != nil {
		return nil, err
	}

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
				mirrorSources[m], err = multireader.NewMirrorSource(m.Verifier, m.URL, multireader.NewHTTPClient(), cfg.UserAgent)
				if err != nil {
					return nil, err
				}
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
