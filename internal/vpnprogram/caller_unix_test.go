//go:build !windows

package vpnprogram

import (
	"net"
	"os"
	"path/filepath"
	"testing"
)

// listenCaller makes a caller socket as the node does.
func listenCaller(t *testing.T) (string, net.Listener) {
	t.Helper()
	// A short folder: a Unix socket's path has a small limit.
	dir, err := os.MkdirTemp("/tmp", "vpn")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(dir) })
	path := filepath.Join(dir, "node.sock")
	listener, err := net.Listen("unix", path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { listener.Close() })
	return path, listener
}
