package main

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"log"
	"net"
	"net/http"
	"net/netip"
	"path/filepath"
	"strconv"
	"sync"
	"sync/atomic"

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
	if cfg.Site == "" || cfg.Cert == "" || cfg.Key == "" || cfg.Bandwidth <= 0 {
		return fmt.Errorf("%s: site, cert, key and positive bandwidth required", path)
	}
	peers, err := loadPeers(filepath.Join(filepath.Dir(path), "clients"))
	if err != nil {
		return err
	}
	s := &server{peers: peers, bandwidth: cfg.Bandwidth, site: http.FileServer(http.Dir(cfg.Site))}
	if s.k, err = openKernel(true); err != nil {
		return err
	}
	defer s.k.conn.Close()
	wan, err := wanAddr(cfg.WAN)
	if err != nil {
		return err
	}
	if err := setupServer(cfg, s.peers); err != nil {
		return err
	}

	https, web := netip.AddrPortFrom(wan, port), netip.AddrPortFrom(wan, 80)
	if s.udp, err = net.ListenUDP("udp4", net.UDPAddrFromAddrPort(https)); err != nil {
		return err
	}
	defer s.udp.Close()

	tlsConf := &tls.Config{GetCertificate: func(*tls.ClientHelloInfo) (*tls.Certificate, error) {
		// Read per handshake, so that a renewed certificate needs no restart.
		c, err := tls.LoadX509KeyPair(cfg.Cert, cfg.Key)
		return &c, err
	}}
	h3 := newHTTP3Server(tlsConf, s)
	defer h3.Close()
	h2 := &http.Server{Addr: https.String(), Handler: s, TLSConfig: tlsConf}
	defer h2.Close()
	mux := http.NewServeMux()
	mux.Handle("/.well-known/acme-challenge/", s.site)
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "https://"+r.Host+r.URL.RequestURI(), http.StatusMovedPermanently)
	})
	httpServer := &http.Server{Addr: web.String(), Handler: mux}
	defer httpServer.Close()
	errc := make(chan error, 3)
	go func() { errc <- h3.Serve(s.udp) }()
	go func() { errc <- h2.ListenAndServeTLS("", "") }()
	go func() { errc <- httpServer.ListenAndServe() }()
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

func (s *server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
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
		return errors.Join(err, s.k.changeSession(p.dev, cmdSessionDel, id))
	}
	log.Printf("%s: tcp session %d from %v", p.Name, id, raw.RemoteAddr())
	return nil
}
