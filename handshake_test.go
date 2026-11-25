package main

import (
	"bufio"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"math/big"
	"net"
	"net/http"
	"net/netip"
	"testing"
	"time"

	"github.com/quic-go/quic-go"
	"github.com/quic-go/quic-go/http3"
)

// TestHandshake runs the real client config and authRequest against the
// server's authenticate over TLS and over QUIC.
func TestHandshake(t *testing.T) {
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	newPSK := func() psk {
		raw := make([]byte, 32)
		rand.Read(raw)
		p, err := parsePSK(base64.StdEncoding.EncodeToString(raw))
		must(err)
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
	cfg := &ClientConfig{Server: netip.MustParseAddr("127.0.0.1"), SNI: "kerntun.test", Pin: base64.StdEncoding.EncodeToString(pin[:])}

	good, other := newPSK(), newPSK()
	s := &server{peers: []peer{{name: "laptop", psk: good}}}
	got := make(chan *sessionKeys, 1)
	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, keys := s.authenticate(r)
		got <- keys
	})
	tlsConf := &tls.Config{Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: key}}}
	quicTLSConf := tlsConf.Clone()
	tcp, err := net.Listen("tcp", "127.0.0.1:0")
	must(err)
	go (&http.Server{Handler: handler, TLSConfig: tlsConf}).ServeTLS(tcp, "", "")
	udp, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	must(err)
	go (&http3.Server{Handler: handler, TLSConfig: quicTLSConf}).Serve(udp)

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	dialTLS := func(conf *tls.Config) (*tls.Conn, error) {
		raw, err := net.Dial("tcp", tcp.Addr().String())
		must(err)
		tc := tls.Client(raw, conf)
		return tc, tc.HandshakeContext(ctx)
	}
	// authenticate sends p's cookie over tc and returns what the server derived.
	authenticate := func(p psk, tc *tls.Conn) (clientKeys, serverKeys *sessionKeys) {
		req, keys, err := (&client{cfg: cfg, psk: p}).authRequest(ctx, tc.ConnectionState())
		must(err)
		must(req.Write(tc))
		_, err = http.ReadResponse(bufio.NewReader(tc), req)
		must(err)
		return keys, <-got
	}
	mirrored := func(c, s *sessionKeys) {
		t.Helper()
		if s == nil || c.tx != s.rx || c.rx != s.tx || c.tx == c.rx {
			t.Fatalf("client and server keys differ or are shared:\n%+v\n%+v", c, s)
		}
	}

	tc, err := dialTLS(clientTLSConfig(cfg, "http/1.1"))
	must(err)
	mirrored(authenticate(good, tc))

	qc, err := quic.DialAddr(ctx, udp.LocalAddr().String(), clientTLSConfig(cfg, "h3"), nil)
	must(err)
	req, clientKeys, err := (&client{cfg: cfg, psk: good}).authRequest(ctx, qc.ConnectionState().TLS)
	must(err)
	_, err = (&http3.Transport{}).NewClientConn(qc).RoundTrip(req)
	must(err)
	mirrored(clientKeys, <-got)

	tc, err = dialTLS(clientTLSConfig(cfg, "http/1.1"))
	must(err)
	if _, keys := authenticate(other, tc); keys != nil {
		t.Fatal("wrong PSK authenticated")
	}

	badPin := &ClientConfig{Pin: base64.StdEncoding.EncodeToString(make([]byte, 32))}
	if _, err := dialTLS(clientTLSConfig(badPin, "http/1.1")); err == nil {
		t.Fatal("wrong pin accepted")
	}
	noPQ := clientTLSConfig(cfg, "http/1.1")
	noPQ.CurvePreferences = []tls.CurveID{tls.X25519}
	if _, err := dialTLS(noPQ); err == nil {
		t.Fatal("non-ML-KEM key exchange accepted")
	}
}
