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

func parsePSK(b64 string) (psk, error) {
	raw, err := base64.StdEncoding.DecodeString(b64)
	if err != nil {
		return psk{}, err
	}
	if len(raw) != 32 {
		return psk{}, errors.New("PSK must decode to 32 bytes")
	}
	return psk{expand(raw, "kerntun auth", 32), expand(raw, "kerntun kdf", 32)}, nil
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

func (p psk) cookie(ekm []byte) string {
	m := hmac.New(sha256.New, p.auth)
	m.Write(ekm)
	return base64.RawURLEncoding.EncodeToString(m.Sum(nil)[:16])
}

// dirKeys is one direction's secrets, packed as struct kt_dir_keys (kmod/uapi.h).
type dirKeys [80]byte

// sessionKeys is what SESSION_NEW needs besides the socket: the HP keys and CIDs
// inside are used by the UDP transport only; a packet's local CID is in rx.
type sessionKeys struct{ tx, rx dirKeys }

func deriveDir(prk []byte, dir string) (d dirKeys) {
	copy(d[:], expand(prk, dir, len(d)))
	return d
}

// keys derives the session keys; the c2s direction is the client's tx and
// the server's rx.
func (p psk) keys(ekm []byte, server bool) *sessionKeys {
	prk, err := hkdf.Extract(sha256.New, ekm, p.kdf)
	if err != nil {
		panic(err)
	}
	k := &sessionKeys{tx: deriveDir(prk, "c2s"), rx: deriveDir(prk, "s2c")}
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
