package main

import (
	"errors"
	"flag"
	"log/slog"
	"os"

	"github.com/mcpherrinm/mirror-mirror/config"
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
}
