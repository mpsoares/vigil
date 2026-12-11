package main

import (
	"context"
	"os"

	"github.com/mpsoares/vigil/internal/cli"
	"github.com/mpsoares/vigil/internal/tui"
)

func main() {
	deps := cli.ScanDependencies{}
	app := &cli.App{
		Stdout:      os.Stdout,
		Stderr:      os.Stderr,
		ScanHandler: cli.NewDefaultScanHandler(deps),
		TUIHandler:  tui.NewHandler(deps),
	}
	os.Exit(app.Run(context.Background(), os.Args[1:]))
}
