package main

import (
	"crypto/hkdf"
	"crypto/hmac"
	"crypto/sha256"
	"crypto/tls"
	"encoding/base64"
	"errors"
	"fmt"
)

type psk struct{ auth, kdf []byte }

func (p *psk) UnmarshalText(text []byte) error {
	raw, err := base64.StdEncoding.AppendDecode(nil, text)
	if err != nil {
		return err
	}
	if len(raw) != 32 {
		return errors.New("PSK must decode to 32 bytes")
	}
	p.auth = expand(raw, "kerntun auth", 32)
	p.kdf = expand(raw, "kerntun kdf", 32)
	return nil
}

func expand(prk []byte, label string, n int) []byte {
	b, err := hkdf.Expand(sha256.New, prk, label, n)
	if err != nil {
		panic(err)
	}
	return b
}

func exporter(cs tls.ConnectionState) ([]byte, error) {
	return cs.ExportKeyingMaterial("EXPORTER-kerntun", nil, 32)
}

func (p *psk) tag(ekm []byte) []byte {
	m := hmac.New(sha256.New, p.auth)
	m.Write(ekm)
	return m.Sum(nil)[:16]
}

// dirKeys is one direction's secrets, packed as struct kt_dir_keys (kmod/uapi.h).
type dirKeys [80]byte

// sessionKeys is what SESSION_NEW needs besides the socket: the HP keys and CIDs
// inside are used by the UDP transport only; a packet's local CID is in rx.
type sessionKeys struct{ tx, rx dirKeys }

func (p *psk) keys(ekm []byte, server bool) *sessionKeys {
	prk, err := hkdf.Extract(sha256.New, ekm, p.kdf)
	if err != nil {
		panic(err)
	}
	k := new(sessionKeys)
	k.tx = dirKeys(expand(prk, "c2s", len(k.tx)))
	k.rx = dirKeys(expand(prk, "s2c", len(k.rx)))
	if server {
		k.tx, k.rx = k.rx, k.tx
	}
	return k
}

// clientTLSConfig authenticates the server by SPKI pin alone and insists on the
// post-quantum key exchange.
func clientTLSConfig(cfg *ClientConfig, alpn string) *tls.Config {
	return &tls.Config{
		ServerName:         cfg.SNI,
		NextProtos:         []string{alpn},
		MinVersion:         tls.VersionTLS13,
		InsecureSkipVerify: true,
		VerifyConnection: func(cs tls.ConnectionState) error {
			if cs.CurveID != tls.X25519MLKEM768 {
				return fmt.Errorf("key exchange is %v, not X25519MLKEM768", cs.CurveID)
			}
			spki := sha256.Sum256(cs.PeerCertificates[0].RawSubjectPublicKeyInfo)
			if base64.StdEncoding.EncodeToString(spki[:]) != cfg.Pin {
				return errors.New("server key does not match pin")
			}
			return nil
		},
	}
}
