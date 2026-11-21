package main

import (
	"context"
	"crypto/subtle"
	"crypto/tls"
	"log"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/BurntSushi/toml"
	"github.com/quic-go/quic-go"
	"github.com/quic-go/quic-go/http3"
)

type quicConnKey struct{}

type peer struct {
	name, dev string
	address   netip.Addr
	ifindex   int
	psk       psk
}

type server struct {
	k         *kernel
	peers     []peer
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
		var c ServerClient
		if _, err := toml.DecodeFile(f, &c); err != nil {
			return err
		}
		p := peer{name: c.Name}
		if p.address, err = netip.ParseAddr(strings.TrimSuffix(filepath.Base(f), ".toml")); err != nil {
			return err
		}
		p.dev = "kt-" + strconv.Itoa(int(p.address.As4()[3]))
		if p.psk, err = parsePSK(c.PSK); err != nil {
			return err
		}
		s.peers = append(s.peers, p)
	}
	if err := setupServer(cfg, s.peers); err != nil {
		return err
	}
	wan, err := wanAddr(cfg.WAN)
	if err != nil {
		return err
	}
	if s.k, err = openKernel(); err != nil {
		return err
	}
	for i := range s.peers {
		p := &s.peers[i]
		if p.ifindex, err = ifindex(p.dev); err != nil {
			return err
		}
		if err = s.k.devSet(p.ifindex, 0); err != nil {
			return err
		}
	}

	https, web := netip.AddrPortFrom(wan, port), netip.AddrPortFrom(wan, 80)
	if s.udp, err = net.ListenUDP("udp4", net.UDPAddrFromAddrPort(https)); err != nil {
		return err
	}

	tlsConf := &tls.Config{GetCertificate: func(*tls.ClientHelloInfo) (*tls.Certificate, error) {
		// Read per handshake: Let's Encrypt IP certificates are replaced every few days.
		c, err := tls.LoadX509KeyPair(cfg.Cert, cfg.Key)
		return &c, err
	}}
	h3 := &http3.Server{
		TLSConfig: tlsConf.Clone(), // http.Server edits its config while serving
		Handler:   http.HandlerFunc(s.handle),
		ConnContext: func(ctx context.Context, c *quic.Conn) context.Context {
			return context.WithValue(ctx, quicConnKey{}, c)
		},
	}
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
	go s.sweep()
	return <-errc
}

// authenticate returns the client whose cookie matches this TLS session, and
// the session keys for it.
func (s *server) authenticate(r *http.Request) (*peer, *sessionKeys) {
	c, err := r.Cookie("sid")
	if err != nil {
		return nil, nil
	}
	ekm, err := exporter(*r.TLS)
	if err != nil {
		return nil, nil
	}
	for _, p := range s.peers {
		if subtle.ConstantTimeCompare([]byte(c.Value), []byte(p.psk.cookie(ekm))) == 1 {
			return &p, p.psk.keys(ekm, true)
		}
	}
	return nil, nil
}

// handle answers everyone with the site; an authenticated request also gets a
// kernel session.
func (s *server) handle(w http.ResponseWriter, r *http.Request) {
	if p, keys := s.authenticate(r); p != nil {
		down, err := s.shape(r, p)
		if err != nil {
			log.Printf("%s: %v", p.name, err)
		} else if qc, ok := r.Context().Value(quicConnKey{}).(*quic.Conn); ok {
			s.installUDP(p, keys, qc)
		} else if h, ok := w.(http.Hijacker); ok {
			if err := s.handoffTCP(h, r, p, keys, down); err != nil {
				log.Printf("%s: tcp session: %v", p.name, err)
			}
			return
		}
	}
	s.site.ServeHTTP(w, r)
}

// shape sets the rate the server sends to p at: what the client's line takes,
// from its down cookie, but no more than the server's bandwidth.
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
	return down, cake(p.dev, down)
}

func (s *server) installUDP(p *peer, keys *sessionKeys, qc *quic.Conn) {
	remote := qc.RemoteAddr().(*net.UDPAddr).AddrPort()
	var id uint32
	err := withFD(s.udp, func(fd int) (err error) {
		id, err = s.k.sessionNew(p.ifindex, fd, keys, remote)
		return err
	})
	if err != nil {
		log.Printf("%s: udp session: %v", p.name, err)
		return
	}
	log.Printf("%s: udp session %d from %v", p.name, id, remote)
	context.AfterFunc(qc.Context(), func() {
		if err := s.k.sessionDel(p.ifindex, id); err != nil {
			log.Printf("%s: delete udp session %d: %v", p.name, id, err)
		}
	})
}

// handoffTCP answers with the site page on the hijacked connection, then gives
// the socket to the kernel. The tls.Conn is never closed on success: that
// would send close_notify on a connection the kernel now owns.
func (s *server) handoffTCP(h http.Hijacker, r *http.Request, p *peer, keys *sessionKeys, down int) (err error) {
	conn, rw, err := h.Hijack()
	if err != nil {
		return err
	}
	defer func() {
		if err != nil {
			conn.Close()
		}
	}()
	rec := httptest.NewRecorder()
	s.site.ServeHTTP(rec, r)
	res := rec.Result()
	res.ContentLength = int64(rec.Body.Len())
	res.Header.Set("Date", time.Now().UTC().Format(http.TimeFormat))
	if err = res.Write(rw); err != nil {
		return err
	}
	if err = rw.Flush(); err != nil {
		return err
	}
	raw := conn.(*tls.Conn).NetConn().(*net.TCPConn)
	defer raw.Close()
	id, err := installTCP(s.k, p.ifindex, raw, keys, down, s.bandwidth)
	if err == nil {
		log.Printf("%s: tcp session %d from %v", p.name, id, raw.RemoteAddr())
	}
	return err
}

func (s *server) sweep() {
	for range time.Tick(time.Second) {
		for _, p := range s.peers {
			sessions, err := s.k.devGet(p.ifindex)
			if err != nil {
				log.Printf("%s: %v", p.name, err)
			}
			for _, ss := range sessions {
				if ss.state != stateDead {
					continue
				}
				log.Printf("%s: session %d dead: %v", p.name, ss.id, ss.err)
				if err := s.k.sessionDel(p.ifindex, ss.id); err != nil {
					log.Printf("%s: delete session %d: %v", p.name, ss.id, err)
				}
			}
		}
	}
}
