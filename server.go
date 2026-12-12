package main

import (
	"context"
	"crypto/hmac"
	"crypto/tls"
	"encoding/base64"
	"errors"
	"fmt"
	"log"
	"net"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"

	"github.com/BurntSushi/toml"
	"github.com/quic-go/quic-go"
	"github.com/quic-go/quic-go/http3"
)

type peer struct {
	Name string `toml:"name"`
	PSK  *psk   `toml:"psk"`

	dev     string
	address netip.Addr
	mu      sync.Mutex
	down    int
}

type server struct {
	k         *kernel
	peers     []*peer
	bandwidth int
	udp       *net.UDPConn
	site      http.Handler
}

func runServer(path string) error {
	cfg := &ServerConfig{}
	if _, err := toml.DecodeFile(path, cfg); err != nil {
		return err
	}
	s := &server{bandwidth: cfg.Bandwidth, site: http.FileServer(http.Dir(cfg.Site))}
	files, err := filepath.Glob(filepath.Join(filepath.Dir(path), "clients", "*.toml"))
	if err != nil {
		return err
	}
	for _, f := range files {
		p := new(peer)
		if _, err := toml.DecodeFile(f, p); err != nil {
			return err
		}
		if p.PSK == nil {
			return fmt.Errorf("%s: missing psk", f)
		}
		if p.address, err = netip.ParseAddr(strings.TrimSuffix(filepath.Base(f), ".toml")); err != nil {
			return err
		}
		p.dev = "kt-" + strconv.Itoa(int(p.address.As4()[3]))
		s.peers = append(s.peers, p)
	}
	if s.k, err = openKernel(); err != nil {
		return err
	}
	wan, err := wanAddr(cfg.WAN)
	if err != nil {
		return err
	}
	if err := setupServer(cfg, s.peers); err != nil {
		return err
	}

	for _, p := range s.peers {
		dead, err := s.k.watch(p.dev)
		if err != nil {
			return err
		}
		go s.reap(p, dead)
	}

	https, web := netip.AddrPortFrom(wan, port), netip.AddrPortFrom(wan, 80)
	if s.udp, err = net.ListenUDP("udp4", net.UDPAddrFromAddrPort(https)); err != nil {
		return err
	}

	tlsConf := &tls.Config{GetCertificate: func(*tls.ClientHelloInfo) (*tls.Certificate, error) {
		// Read per handshake, so that a renewed certificate needs no restart.
		c, err := tls.LoadX509KeyPair(cfg.Cert, cfg.Key)
		return &c, err
	}}
	h3 := newHTTP3Server(tlsConf, http.HandlerFunc(s.handle))
	h2 := &http.Server{Addr: https.String(), Handler: http.HandlerFunc(s.handle), TLSConfig: tlsConf}
	mux := http.NewServeMux()
	mux.Handle("/.well-known/acme-challenge/", s.site)
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "https://"+r.Host+r.URL.RequestURI(), http.StatusMovedPermanently)
	})
	errc := make(chan error, 3)
	go func() { errc <- h3.Serve(s.udp) }()
	go func() { errc <- h2.ListenAndServeTLS("", "") }()
	go func() { errc <- (&http.Server{Addr: web.String(), Handler: mux}).ListenAndServe() }()
	return <-errc
}

type sessionUsedKey struct{}

func newHTTP3Server(tlsConf *tls.Config, handler http.Handler) *http3.Server {
	return &http3.Server{
		TLSConfig:  tlsConf.Clone(), // http.Server edits its config while serving
		QUICConfig: &quic.Config{Allow0RTT: false},
		Handler:    handler,
		ConnContext: func(ctx context.Context, _ *quic.Conn) context.Context {
			return context.WithValue(ctx, sessionUsedKey{}, new(atomic.Bool))
		},
	}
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
		if !hmac.Equal(tag, p.PSK.tag(ekm)) {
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

func (s *server) handle(w http.ResponseWriter, r *http.Request) {
	remote, isH3 := r.Context().Value(http3.RemoteAddrContextKey).(*net.UDPAddr)
	if !isH3 {
		w.Header().Set("Alt-Svc", `h3=":443"`)
	}
	p, keys := s.authenticate(r)
	if p == nil {
		s.site.ServeHTTP(w, r)
		return
	}
	down, err := s.shape(r, p)
	if err != nil {
		log.Printf("%s: %v", p.Name, err)
		w.WriteHeader(http.StatusInternalServerError)
		return
	}
	if isH3 {
		id, err := s.k.installUDP(p.dev, s.udp, keys, remote.AddrPort())
		if err != nil {
			log.Printf("%s: udp session: %v", p.Name, err)
			w.WriteHeader(http.StatusInternalServerError)
			return
		}
		log.Printf("%s: udp session %d from %v", p.Name, id, remote)
		w.WriteHeader(http.StatusNoContent)
		return
	}
	h, ok := w.(http.Hijacker)
	if !ok {
		w.WriteHeader(http.StatusHTTPVersionNotSupported)
		return
	}
	if err := s.handoffTCP(h, p, keys, down); err != nil {
		log.Printf("%s: tcp session: %v", p.Name, err)
	}
}

func (s *server) shape(r *http.Request, p *peer) (int, error) {
	c, err := r.Cookie("down")
	if err != nil {
		return 0, err
	}
	down, err := strconv.Atoi(c.Value)
	if err != nil {
		return 0, err
	}
	down = min(down, s.bandwidth)
	if down <= 0 {
		return 0, errors.New("down must be positive")
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.down != down {
		if err := cake(p.dev, down); err != nil {
			return 0, err
		}
		p.down = down
	}
	return down, nil
}

func (s *server) handoffTCP(h http.Hijacker, p *peer, keys *sessionKeys, down int) error {
	conn, _, err := h.Hijack()
	if err != nil {
		return err
	}
	raw := conn.(*tls.Conn).NetConn().(*net.TCPConn)
	defer raw.Close() // tls.Conn.Close would write close_notify after the handoff.
	id, err := s.k.installTCP(p.dev, raw, keys, down, s.bandwidth)
	if err != nil {
		return err
	}
	// The client waits for this response before sending its first data record.
	if _, err := conn.Write([]byte("HTTP/1.1 204 No Content\r\n\r\n")); err != nil {
		return errors.Join(err, s.k.sessionDel(p.dev, id))
	}
	log.Printf("%s: tcp session %d from %v", p.Name, id, raw.RemoteAddr())
	return nil
}

func (s *server) reap(p *peer, dead *os.File) {
	defer dead.Close()
	var event [8]byte
	for {
		if _, err := dead.Read(event[:]); err != nil {
			log.Fatal(err)
		}
		sessions, err := s.k.devGet(p.dev)
		if errors.Is(err, syscall.ENODEV) {
			return
		}
		if err != nil {
			log.Fatalf("%s: %v", p.Name, err)
		}
		for _, ss := range sessions {
			if ss.Errno == 0 {
				continue
			}
			log.Printf("%s: session %d dead: %v", p.Name, ss.ID, syscall.Errno(ss.Errno))
			if err := s.k.sessionDel(p.dev, ss.ID); err != nil {
				log.Printf("%s: delete session %d: %v", p.Name, ss.ID, err)
			}
		}
	}
}
