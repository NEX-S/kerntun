package main

import "net/netip"

// The server end of every tunnel is serverInner (also where unbound listens);
// each client has its own address. Each side shapes what it sends to the rate of
// the line it sends to: cake on the kt device, and the TCP transport paces its
// outer socket slightly faster so the queue stays in cake.
const (
	serverInner = "10.99.0.1"
	port        = 443
)

type ClientConfig struct {
	Mode    string     `toml:"mode"` // "global" or "smart"
	Server  netip.Addr `toml:"server"`
	SNI     string     `toml:"sni"` // empty: connect by IP, no SNI
	Pin     string     `toml:"pin"` // base64 SHA-256 of the server's SubjectPublicKeyInfo
	PSK     string     `toml:"psk"` // base64, 32 bytes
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

// ServerClient is clients/<address>.toml next to the server config.
type ServerClient struct {
	Name string `toml:"name"`
	PSK  string `toml:"psk"`
}
