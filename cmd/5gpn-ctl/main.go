// Command 5gpn-ctl is the 5GPN-X management CLI: the Go replacement for
// install.sh's 5gpn-ctl mode (27 options plus no-argument install).
//
// It only parses arguments and delegates to the internal packages that own
// each behaviour (manage/rules/dns/cert/profile/service/host/dataplane);
// it contains no management logic of its own beyond output formatting
// copied from the shell originals.
package main

import (
	"context"
	"fmt"
	"os"
	"os/signal"
	"syscall"
)

func main() {
	cli, err := NewProductionCLI()
	if err != nil {
		fmt.Fprintf(os.Stderr, "error: %v\n", err)
		os.Exit(1)
	}
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	os.Exit(cli.Run(ctx, os.Args[1:]))
}
