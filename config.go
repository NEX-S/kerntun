package main

import "net/netip"

// The server end of every tunnel is serverInner (also where unbound listens);
// clients get their own address from the config. Both directions are shaped to
// a fixed rate: cake on the kt devices, and the TCP transport paces its outer
// socket slightly faster so the queue stays in cake.
const (
	serverInner = "10.99.0.1"
	port        = 443
	shape       = "100mbit"
	rate        = 100e6 / 8 // bytes per second
)

type ClientConfig struct {
	Mode    string     `toml:"mode"` // "global" or "smart"
	Server  netip.Addr `toml:"server"`
	SNI     string     `toml:"sni"` // empty: connect by IP, no SNI
	Pin     string     `toml:"pin"` // base64 SHA-256 of the server's SubjectPublicKeyInfo
	PSK     string     `toml:"psk"` // base64, 32 bytes
	Address netip.Addr `toml:"address"`
}

type ServerConfig struct {
	Cert    string         `toml:"cert"`
	Key     string         `toml:"key"`
	Site    string         `toml:"site"` // static decoy site, also the ACME webroot
	WAN     string         `toml:"wan"`
	Clients []ServerClient `toml:"client"`
}

type ServerClient struct {
	Name    string     `toml:"name"` // device is kt-<name>
	PSK     string     `toml:"psk"`
	Address netip.Addr `toml:"address"`
}
