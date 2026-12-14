package main

import (
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	"github.com/BurntSushi/toml"
)

// serverInner is the server end of every tunnel, where unbound also listens.
const (
	serverInner = "10.99.0.1"
	port        = 443
)

type ClientConfig struct {
	Server  netip.Addr `toml:"server"`
	SNI     string     `toml:"sni"` // the certificate's name; <VPS_IP>.nip.io unless there is a domain
	Pin     string     `toml:"pin"` // base64 SHA-256 of the server's SubjectPublicKeyInfo
	PSK     *psk       `toml:"psk"` // base64, 32 bytes
	Address netip.Addr `toml:"address"`
	Down    int        `toml:"down"`   // Mbit/s this line receives; the server sends at most that
	Up      int        `toml:"up"`     // Mbit/s this line sends
	CNDNS   netip.Addr `toml:"cn_dns"` // smart mode: resolver for the listed CN domains, reached directly
	DNS     netip.Addr `toml:"dns"`    // every other name, through the tunnel
}

type ServerConfig struct {
	Cert      string `toml:"cert"`
	Key       string `toml:"key"`
	Site      string `toml:"site"` // static decoy site, also the ACME webroot
	WAN       string `toml:"wan"`
	Bandwidth int    `toml:"bandwidth"` // Mbit/s total server egress, shaped on WAN
}

func loadClient(path string) (*ClientConfig, error) {
	var cfg ClientConfig
	if _, err := toml.DecodeFile(path, &cfg); err != nil {
		return nil, err
	}
	if cfg.PSK == nil || cfg.Pin == "" || cfg.SNI == "" {
		return nil, fmt.Errorf("%s: psk, pin and sni required", path)
	}
	if !cfg.Server.Is4() || !cfg.Address.Is4() || !cfg.DNS.Is4() {
		return nil, fmt.Errorf("%s: server, address and dns must be IPv4 addresses", path)
	}
	if cfg.Up <= 0 || cfg.Down <= 0 {
		return nil, fmt.Errorf("%s: up and down must be positive", path)
	}
	return &cfg, nil
}

func loadPeers(dir string) ([]*peer, error) {
	files, err := os.ReadDir(dir)
	if err != nil {
		return nil, err
	}
	var peers []*peer
	for _, file := range files {
		ip, ok := strings.CutSuffix(file.Name(), ".toml")
		if !ok {
			continue
		}
		path := filepath.Join(dir, file.Name())
		addr, err := netip.ParseAddr(ip)
		if err != nil || !addr.Is4() {
			return nil, fmt.Errorf("%s: expected IPv4 address as filename", path)
		}
		p := &peer{address: addr, dev: "kt-" + strconv.Itoa(int(addr.As4()[3]))}
		if _, err := toml.DecodeFile(path, p); err != nil {
			return nil, fmt.Errorf("%s: %w", path, err)
		}
		if p.PSK == nil {
			return nil, fmt.Errorf("%s: missing psk", path)
		}
		peers = append(peers, p)
	}
	return peers, nil
}
