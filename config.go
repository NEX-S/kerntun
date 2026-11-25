package main

import "net/netip"

// serverInner is the server end of every tunnel, where unbound also listens.
const (
	serverInner = "10.99.0.1"
	port        = 443
)

type ClientConfig struct {
	Server  netip.Addr `toml:"server"`
	SNI     string     `toml:"sni"` // the certificate's name; <VPS_IP>.nip.io unless there is a domain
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
