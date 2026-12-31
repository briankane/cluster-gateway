// Command spire-provider serves the SPIRE credential provider.
package main

import (
	"context"
	"log/slog"
	"os"
	"os/signal"
	"syscall"

	"github.com/spf13/pflag"

	"github.com/oam-dev/cluster-gateway/credential-providers/sdk"
	"github.com/oam-dev/cluster-gateway/credential-providers/spire"
)

func main() {
	o := sdk.Options{Name: "spire"}
	var so spire.Options
	sdk.BindFlags(pflag.CommandLine, &o)
	pflag.StringVar(&so.Hub, "hub", "", "name of this hub, a DNS label; tokens for a cluster have the audience kubevela:<hub>:<cluster>")
	pflag.StringVar(&so.Socket, "workload-api-socket", "/spiffe-workload-api/spire-agent.sock", "path of the SPIFFE Workload API socket")
	pflag.StringVar(&so.SPIFFEID, "spiffe-id", "", "SPIFFE ID to use, needed when the agent issues this container more than one")
	pflag.Parse()

	if err := run(o, so); err != nil {
		slog.Error("SPIRE provider stopped", "error", err)
		os.Exit(1)
	}
}

func run(o sdk.Options, so spire.Options) error {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	p, err := spire.New(ctx, so)
	if err != nil {
		return err
	}
	defer func() { _ = p.Close() }()
	return sdk.Run(ctx, p, o)
}
