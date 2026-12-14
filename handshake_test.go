package main

import (
	"bufio"
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"fmt"
	"math/big"
	"net"
	"net/http"
	"testing"
	"time"

	"github.com/quic-go/quic-go"
	"github.com/quic-go/quic-go/http3"
)

func TestConcurrentTags(t *testing.T) {
	var p psk
	if err := p.UnmarshalText([]byte("AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8=")); err != nil {
		t.Fatal(err)
	}
	for i, want := range []string{"8fd9d5f2e778c51f9937eb7c3fc9e095", "c9074e99cf74ea9788c53d72eed0ba31"} {
		t.Run(want, func(t *testing.T) {
			t.Parallel()
			ekm := bytes.Repeat([]byte{byte(i)}, 32)
			for range 32 {
				if got := fmt.Sprintf("%x", p.tag(ekm)); got != want {
					t.Fatalf("tag %d: got %s, want %s", i, got, want)
				}
			}
		})
	}
}

// TestHandshake runs the real client config and authRequest against the
// server's authenticate over TLS and over QUIC.
func TestHandshake(t *testing.T) {
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	newPSK := func() *psk {
		var raw [32]byte
		rand.Read(raw[:])
		p := new(psk)
		must(p.UnmarshalText(base64.StdEncoding.AppendEncode(nil, raw[:])))
		return p
	}

	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	must(err)
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), NotAfter: time.Now().Add(time.Hour)}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	must(err)
	spki, err := x509.MarshalPKIXPublicKey(&key.PublicKey)
	must(err)
	pin := sha256.Sum256(spki)
	cfg := &ClientConfig{SNI: "kerntun.test", Pin: base64.StdEncoding.EncodeToString(pin[:]), PSK: newPSK()}
	c := &client{cfg: cfg}
	s := &server{peers: []*peer{{PSK: newPSK()}, {PSK: cfg.PSK}}}
	got := make(chan *sessionKeys, 2)
	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, keys := s.authenticate(r)
		got <- keys
	})
	tlsConf := &tls.Config{Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: key}}}
	h3Server := newHTTP3Server(tlsConf, handler)
	tcp, err := net.Listen("tcp", "127.0.0.1:0")
	must(err)
	defer tcp.Close()
	go (&http.Server{Handler: handler, TLSConfig: tlsConf}).ServeTLS(tcp, "", "")
	udp, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	must(err)
	defer udp.Close()
	go h3Server.Serve(udp)

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	dialTLS := func(conf *tls.Config) (*tls.Conn, error) {
		raw, err := net.Dial("tcp", tcp.Addr().String())
		must(err)
		t.Cleanup(func() { raw.Close() })
		tc := tls.Client(raw, conf)
		return tc, tc.HandshakeContext(ctx)
	}
	authenticate := func(tc *tls.Conn) (*sessionKeys, *sessionKeys) {
		req, keys, err := c.authRequest(ctx, tc.ConnectionState())
		must(err)
		must(req.Write(tc))
		resp, err := http.ReadResponse(bufio.NewReader(tc), req)
		must(err)
		resp.Body.Close()
		return keys, <-got
	}
	mirrored := func(c, s *sessionKeys) {
		t.Helper()
		if s == nil || c.tx != s.rx || c.rx != s.tx || c.tx == c.rx {
			t.Fatal("client and server keys differ or are shared")
		}
	}

	tc, err := dialTLS(clientTLSConfig(cfg, "http/1.1"))
	must(err)
	mirrored(authenticate(tc))

	qc, err := quic.DialAddr(ctx, udp.LocalAddr().String(), clientTLSConfig(cfg, "h3"), nil)
	must(err)
	defer qc.CloseWithError(0, "")
	req, clientKeys, err := c.authRequest(ctx, qc.ConnectionState().TLS)
	must(err)
	h3 := (&http3.Transport{}).NewClientConn(qc)
	roundTrip := func(req *http.Request) error {
		resp, err := h3.RoundTrip(req)
		if err != nil {
			return err
		}
		return resp.Body.Close()
	}
	site := req.Clone(ctx)
	site.Header.Del("Cookie")
	must(roundTrip(site))
	if <-got != nil {
		t.Fatal("ordinary request authenticated")
	}
	done := make(chan error, 1)
	go func() { done <- roundTrip(req.Clone(ctx)) }()
	must(roundTrip(req.Clone(ctx)))
	must(<-done)
	first, second := <-got, <-got
	if first == nil {
		first, second = second, first
	}
	mirrored(clientKeys, first)
	if second != nil {
		t.Fatal("same HTTP/3 connection authenticated twice")
	}

	noPQ := clientTLSConfig(cfg, "http/1.1")
	noPQ.CurvePreferences = []tls.CurveID{tls.X25519}
	if _, err := dialTLS(noPQ); err == nil {
		t.Fatal("client accepted non-ML-KEM key exchange")
	}
	noPQ = noPQ.Clone()
	noPQ.VerifyConnection = nil
	tc, err = dialTLS(noPQ)
	must(err)
	if _, keys := authenticate(tc); keys != nil {
		t.Fatal("server accepted non-ML-KEM key exchange")
	}

	tc, err = dialTLS(clientTLSConfig(cfg, "http/1.1"))
	must(err)
	cfg.PSK = newPSK()
	if _, keys := authenticate(tc); keys != nil {
		t.Fatal("wrong PSK authenticated")
	}

	badPin := &ClientConfig{Pin: base64.StdEncoding.EncodeToString(make([]byte, 32))}
	if _, err := dialTLS(clientTLSConfig(badPin, "http/1.1")); err == nil {
		t.Fatal("wrong pin accepted")
	}
}
