package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"log/slog"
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
// for each issuer and mirror that they read from.
func newMirrors(cfg *config.Config, store *storage.Storage, janitor *storage.Janitor, logger *slog.Logger) ([]*mirror.Mirror, error) {
	data, err := os.ReadFile(cfg.CosignersFile)
	if err != nil {
		return nil, fmt.Errorf("reading cosigners: %w", err)
	}
	cosigners, err := config.ParseCosignerList(data)
	if err != nil {
		return nil, fmt.Errorf("parsing cosigners: %w", err)
	}
	data, err = os.ReadFile(cfg.CosignerKeysFile)
	if err != nil {
		return nil, fmt.Errorf("reading cosigner keys: %w", err)
	}
	keys, err := config.ParseCosignerKeys(data)
	if err != nil {
		return nil, fmt.Errorf("parsing cosigner keys: %w", err)
	}

	issuers := make(map[string]*multireader.Source) // by BaseID
	for _, issuer := range cosigners.Issuers {
		issuers[issuer.BaseID], err = multireader.NewSource(issuer.Signer, keys, cfg.UserAgent)
		if err != nil {
			return nil, err
		}
	}
	var sources []*multireader.Source
	for _, m := range cosigners.Mirrors {
		source, err := multireader.NewSource(m.Signer, keys, cfg.UserAgent)
		if err != nil {
			return nil, err
		}
		sources = append(sources, source)
	}

	var mirrors []*mirror.Mirror
	for _, l := range cfg.Logs {
		issuer, ok := issuers[l.Issuer]
		if !ok {
			return nil, fmt.Errorf("issuer %q is not in the cosigner list", l.Issuer)
		}
		reader := multireader.NewMultiReader(issuer, l.Number, sources, store, logger)
		m, err := mirror.New(reader, store, janitor, logger)
		if err != nil {
			return nil, fmt.Errorf("log %d of issuer %s: %w", l.Number, l.Issuer, err)
		}
		mirrors = append(mirrors, m)
	}
	return mirrors, nil
}
