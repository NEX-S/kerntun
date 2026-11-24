package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestWriteMode(t *testing.T) {
	path := filepath.Join(t.TempDir(), "client.toml")
	original := "# smart | global\nmode = \"smart\" # selected mode\nserver = \"203.0.113.10\"\npsk = \"secret\"\n"
	if err := os.WriteFile(path, []byte(original), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := writeMode(path, "global"); err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if string(data) != strings.Replace(original, `"smart"`, `"global"`, 1) {
		t.Fatalf("configuration changed beyond mode:\n%s", data)
	}
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0o600 {
		t.Fatalf("permissions = %o", info.Mode().Perm())
	}
}
