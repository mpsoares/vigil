package main

import (
	"context"
	"os"
	"os/signal"
	"syscall"

	"github.com/mpsoares/vigil/internal/cli"
	"github.com/mpsoares/vigil/internal/tui"
)

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	deps := cli.ScanDependencies{}
	app := &cli.App{
		Stdout:      os.Stdout,
		Stderr:      os.Stderr,
		ScanHandler: cli.NewDefaultScanHandler(deps),
		TUIHandler:  tui.NewHandler(deps),
	}
	os.Exit(app.Run(ctx, os.Args[1:]))
}
