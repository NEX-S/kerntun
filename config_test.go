package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestIPv6PeerFile(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "::1.toml")
	if err := os.WriteFile(path, []byte(`psk = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="`), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := loadPeers(dir); err == nil || !strings.Contains(err.Error(), path) {
		t.Fatalf("expected a configuration error naming the IPv6 peer file, got %v", err)
	}
}
