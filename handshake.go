package main

import (
	"context"
	"crypto/hkdf"
	"crypto/hmac"
	"crypto/sha256"
	"crypto/tls"
	"encoding/base64"
	"errors"
	"fmt"
	"hash"
	"net/http"
	"strconv"
	"sync"
	"sync/atomic"
)

type psk struct {
	kdf []byte

	// Authentication scans peers on concurrent handshakes. Reuse the keyed hash.
	mu   sync.Mutex
	auth hash.Hash
	sum  [sha256.Size]byte
}

func (p *psk) UnmarshalText(text []byte) error {
	raw, err := base64.StdEncoding.AppendDecode(nil, text)
	if err != nil {
		return err
	}
	if len(raw) != 32 {
		return errors.New("PSK must decode to 32 bytes")
	}
	p.auth = hmac.New(sha256.New, expand(raw, "kerntun auth", 32))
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

func (p *psk) tag(ekm []byte) [16]byte {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.auth.Reset()
	p.auth.Write(ekm)
	return [16]byte(p.auth.Sum(p.sum[:0]))
}

func (c *client) authRequest(ctx context.Context, cs tls.ConnectionState) (*http.Request, *sessionKeys, error) {
	ekm, err := exporter(cs)
	if err != nil {
		return nil, nil, err
	}
	req, err := http.NewRequestWithContext(ctx, "GET", "https://"+c.cfg.SNI+"/", nil)
	if err != nil {
		return nil, nil, err
	}
	tag := c.cfg.PSK.tag(ekm)
	sid := base64.RawURLEncoding.EncodeToString(tag[:])
	req.Header.Set("Cookie", "sid="+sid+"; down="+strconv.Itoa(c.cfg.Down))
	return req, c.cfg.PSK.keys(ekm, false), nil
}

func (s *server) authenticate(r *http.Request) (*peer, *sessionKeys) {
	cs := r.TLS
	if cs == nil || !cs.HandshakeComplete || cs.Version != tls.VersionTLS13 || cs.CurveID != tls.X25519MLKEM768 {
		return nil, nil
	}
	c, err := r.Cookie("sid")
	if err != nil || len(c.Value) != base64.RawURLEncoding.EncodedLen(16) {
		return nil, nil
	}
	tag, err := base64.RawURLEncoding.Strict().DecodeString(c.Value)
	if err != nil {
		return nil, nil
	}
	ekm, err := exporter(*cs)
	if err != nil {
		return nil, nil
	}
	for _, p := range s.peers {
		want := p.PSK.tag(ekm)
		if !hmac.Equal(tag, want[:]) {
			continue
		}
		// HTTP/3 streams share an exporter. Reinstalling its keys would reuse nonces.
		if r.ProtoMajor == 3 {
			used, ok := r.Context().Value(sessionUsedKey{}).(*atomic.Bool)
			if !ok || used.Swap(true) {
				return nil, nil
			}
		}
		return p, p.PSK.keys(ekm, true)
	}
	return nil, nil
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
