// Command autobyteus-vpn is the AutoByteus VPN program: it runs the VPN of one AutoByteus node with WireGuard inside
// the program (no system network interface, no administrator password), as the server of the owner's own VPN or as a
// computer that joined one. It hands each connection that arrives at the node's private address to the node with the
// caller the WireGuard key proved, and relays the node's and the desktop's connections into the VPN. Its server part
// talks to it in JSON lines on stdin/stdout (internal/control); closing stdin stops it.
//
// Usage:
//
//	autobyteus-vpn --state-dir <dir> --caller-socket <path>
package main

import (
	"context"
	"flag"
	"log"
	"os"
	"os/signal"
	"syscall"

	"github.com/AutoByteus/autobyteus-tailscale/internal/vpnprogram"
)

// version is set at build time (-ldflags "-X main.version=…").
var version = "dev"

func main() {
	os.Exit(run())
}

func run() int {
	stateDir := flag.String("state-dir", "", "the folder that holds this computer's VPN")
	callerSocket := flag.String("caller-socket", "", "the AutoByteus node's caller socket (Unix socket or named pipe)")
	flag.Parse()
	logger := log.New(os.Stderr, "autobyteus-vpn: ", log.LstdFlags)
	if *stateDir == "" || *callerSocket == "" {
		logger.Print("--state-dir and --caller-socket are needed")
		return 2
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	config := vpnprogram.Config{StateDir: *stateDir, CallerSocket: *callerSocket, Version: version, Logf: logger.Printf}
	if err := vpnprogram.Run(ctx, config, os.Stdin, os.Stdout); err != nil {
		logger.Print(err)
		return 1
	}
	return 0
}
