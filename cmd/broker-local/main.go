// Command broker-local runs local mode: the broker with stand-ins for its
// identity providers and an Amazon Cognito user pool emulator, for
// development only. See docs/local-mode.md.
package main

import (
	"context"
	"flag"
	"fmt"
	"log/slog"
	"net"
	"os"
	"os/signal"
	"syscall"

	"github.com/cruxstack/generic-oidc-broker/internal/local"
)

func main() {
	configFile := flag.String("config", "", "JSON config file (default $LOCAL_CONFIG_FILE)")
	flag.Parse()

	var level slog.LevelVar
	logger := slog.New(slog.NewTextHandler(os.Stdout, &slog.HandlerOptions{Level: &level}))
	if err := run(logger, &level, *configFile); err != nil {
		logger.Error("local mode stopped", "error", err)
		os.Exit(1)
	}
}

func run(logger *slog.Logger, level *slog.LevelVar, configFile string) error {
	settings, err := local.LoadSettings(os.Getenv)
	if err != nil {
		return err
	}
	if configFile != "" {
		settings.ConfigFile = configFile
	}
	level.Set(settings.LogLevel)
	cfg, err := local.LoadConfig(settings.ConfigFile)
	if err != nil {
		return fmt.Errorf("loading config: %w", err)
	}

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	l, err := local.New(ctx, settings, cfg, logger)
	if err != nil {
		return err
	}
	defer l.Close()

	ln, err := net.Listen("tcp", settings.ListenAddr())
	if err != nil {
		return err
	}
	state := settings.StateDir
	if state == "" {
		state = "memory"
	}
	logger.Warn("local mode is for development only: its identity providers and Cognito are stand-ins")
	logger.Info("listening", "addr", ln.Addr().String(), "public_url", settings.PublicURL, "state", state)
	return l.Serve(ctx, ln)
}
