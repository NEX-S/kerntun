package main

import (
	"bufio"
	"context"
	"crypto/tls"
	"io"
	"log"
	"net"
	"net/http"
	"net/netip"
	"os"
	"os/signal"
	"strconv"
	"syscall"
	"time"

	"github.com/BurntSushi/toml"
	"github.com/quic-go/quic-go"
	"github.com/quic-go/quic-go/http3"
)

const (
	overlap    = 10 * time.Second // a replaced session lives this long; also the UDP trial length
	window     = 5                // seconds of stats the UDP health check looks at
	minBackoff = time.Minute
	maxBackoff = 30 * time.Minute
)

const (
	transportUDP = 1
	transportTCP = 2
)

var transportName = [...]string{transportUDP: "udp", transportTCP: "tcp"}

// session is one authenticated outer connection and its kernel session.
type session struct {
	id         uint32
	transport  uint8
	closeOuter func() // UDP only: the TCP socket is closed right after the handoff
}

type client struct {
	cfg     *ClientConfig
	k       *kernel
	ifindex int
	psk     psk

	cur, prev session        // prev.id == 0: none
	until     time.Time      // prev is closed then
	hist      []sessionStats // cur's last window+1 samples
	udpAt     time.Time      // next UDP trial while on TCP
	backoff   time.Duration
}

func runClient(path string) error {
	cfg := &ClientConfig{}
	if _, err := toml.DecodeFile(path, cfg); err != nil {
		return err
	}
	c := &client{cfg: cfg, backoff: minBackoff}
	var err error
	if c.psk, err = parsePSK(cfg.PSK); err != nil {
		return err
	}
	if c.ifindex, err = setupClient(cfg); err != nil {
		return err
	}
	// A reload (mode switch) re-applies setupClient and leaves the tunnel alone. It
	// has its own goroutine so that it applies at once, also while the loop below
	// is busy reconnecting.
	reload := make(chan os.Signal, 1)
	signal.Notify(reload, syscall.SIGHUP)
	go func() {
		for range reload {
			if _, err := setupClient(cfg); err != nil {
				log.Fatal(err)
			}
		}
	}()
	if c.k, err = openKernel(); err != nil {
		return err
	}
	if err := startDNS(cfg); err != nil {
		return err
	}
	if err := c.promote(c.connectAny(transportUDP)); err != nil {
		return err
	}
	if err := ready(); err != nil {
		return err
	}
	for {
		if err := c.tick(); err != nil {
			return err
		}
		time.Sleep(time.Second)
	}
}

// ready tells systemd that the tunnel is up; kerntun-client.service is Type=notify.
func ready() error {
	addr := os.Getenv("NOTIFY_SOCKET")
	if addr == "" {
		return nil // not started by systemd
	}
	c, err := net.Dial("unixgram", addr)
	if err != nil {
		return err
	}
	defer c.Close()
	_, err = c.Write([]byte("READY=1"))
	return err
}

func (c *client) tick() error {
	sessions, err := c.k.devGet(c.ifindex)
	if err != nil {
		return err
	}
	var s sessionStats
	dead := true
	for _, x := range sessions {
		switch x.id {
		case c.cur.id:
			s, dead = x, x.state >= stateLimit
			c.hist = append(c.hist[max(0, len(c.hist)-window):], x)
		case c.prev.id:
		default:
			c.drop(session{id: x.id}) // a previous process's session
		}
	}

	now := time.Now()
	t := c.cur.transport
	udp := t == transportUDP
	bad := udp && c.degraded()
	trial := udp && c.prev.transport == transportTCP
	var why string
	switch {
	case trial && (dead || bad):
		log.Print("udp trial failed, back to tcp")
		c.backoff = min(2*c.backoff, maxBackoff)
		return c.promote(c.prev)
	case dead:
		log.Printf("%s session lost (state %d, %v), reconnecting", transportName[t], s.state, s.err)
		return c.promote(c.connectAny(t))
	case bad:
		t, why = transportTCP, "udp degraded, switching to tcp"
	case s.state == stateRotate || s.rxPackets+s.rxLost >= 1<<26:
		why = "rotating " + transportName[t] + " session"
	case c.prev.id != 0 && now.After(c.until):
		if trial {
			log.Print("udp trial succeeded")
			c.backoff = minBackoff
		}
		c.drop(c.prev)
		c.prev = session{}
		return nil
	case !udp && now.After(c.udpAt):
		t, why = transportUDP, "udp trial"
	default:
		return nil
	}
	next, err := c.connect(t)
	if err != nil {
		log.Printf("connect %s: %v", transportName[t], err)
		if t == transportUDP && !udp {
			c.backoff = min(2*c.backoff, maxBackoff)
			c.udpAt = now.Add(c.backoff)
		}
		return nil
	}
	log.Print(why)
	return c.promote(next)
}

// degraded reports whether, over the last window seconds, UDP lost more than
// 20% of at least 200 expected packets, or we sent at least 10 packets and got
// nothing back. The 10 keeps one lost heartbeat reply from flipping the transport.
func (c *client) degraded() bool {
	if len(c.hist) <= window {
		return false
	}
	a, b := c.hist[0], c.hist[window]
	rx, tx := int64(b.rxPackets-a.rxPackets), b.txPackets-a.txPackets
	lost := int64(b.rxLost - a.rxLost)
	return rx+lost >= 200 && lost*5 > rx+lost || tx >= 10 && rx == 0
}

// promote makes s the session the device sends on and keeps the one it
// replaces for the overlap. Rotation, the TCP switch, the UDP trial and its
// fallback are all this.
func (c *client) promote(s session) error {
	if err := c.k.devSet(c.ifindex, s.id); err != nil {
		return err
	}
	if c.prev.id != 0 && c.prev.id != s.id {
		c.drop(c.prev)
	}
	if s.transport == transportTCP && c.cur.transport != transportTCP {
		c.udpAt = time.Now().Add(c.backoff)
	}
	c.prev, c.cur, c.until, c.hist = c.cur, s, time.Now().Add(overlap), nil
	return nil
}

func (c *client) drop(s session) {
	if err := c.k.sessionDel(c.ifindex, s.id); err != nil {
		log.Printf("delete session %d: %v", s.id, err)
	}
	if s.closeOuter != nil {
		s.closeOuter()
	}
}

// connectAny retries until it has a session: first, then the other transport,
// then both again every 5 seconds.
func (c *client) connectAny(first uint8) session {
	for {
		for _, t := range [...]uint8{first, transportUDP + transportTCP - first} {
			s, err := c.connect(t)
			if err == nil {
				log.Printf("connected over %s", transportName[t])
				return s
			}
			log.Printf("connect %s: %v", transportName[t], err)
		}
		time.Sleep(5 * time.Second)
	}
}

func (c *client) connect(t uint8) (s session, err error) {
	timeout := 10 * time.Second
	if t == transportUDP {
		timeout = 3 * time.Second
	}
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	s = session{transport: t}
	if t == transportUDP {
		err = c.connectUDP(ctx, &s)
	} else {
		err = c.connectTCP(ctx, &s)
	}
	return s, err
}

// authRequest builds the authenticated GET / for a finished TLS handshake and
// the session keys that go with it.
func (c *client) authRequest(ctx context.Context, cs tls.ConnectionState) (*http.Request, *sessionKeys, error) {
	ekm, err := exporter(cs)
	if err != nil {
		return nil, nil, err
	}
	host := c.cfg.SNI
	if host == "" {
		host = c.cfg.Server.String()
	}
	req, err := http.NewRequestWithContext(ctx, "GET", "https://"+host+"/", nil)
	if err != nil {
		return nil, nil, err
	}
	req.Header.Set("Cookie", "sid="+c.psk.cookie(ekm)+"; down="+strconv.Itoa(c.cfg.Down))
	return req, c.psk.keys(ekm, false), nil
}

func (c *client) connectUDP(ctx context.Context, s *session) (err error) {
	udp, err := inPhysical(func() (*net.UDPConn, error) { return net.ListenUDP("udp4", nil) })
	if err != nil {
		return err
	}
	tr := &quic.Transport{Conn: udp}
	var qc *quic.Conn
	s.closeOuter = func() {
		if qc != nil {
			qc.CloseWithError(0, "")
		}
		tr.Close()
		udp.Close()
	}
	defer func() {
		if err != nil {
			s.closeOuter()
		}
	}()

	remote := netip.AddrPortFrom(c.cfg.Server, port)
	// No keep-alives: the QUIC connection's only job is the handshake. It idles out
	// after 30s; the kernel session then keeps the 5-tuple alive on its own.
	qc, err = tr.Dial(ctx, net.UDPAddrFromAddrPort(remote),
		clientTLSConfig(c.cfg, "h3"), nil)
	if err != nil {
		return err
	}
	req, keys, err := c.authRequest(ctx, qc.ConnectionState().TLS)
	if err != nil {
		return err
	}
	resp, err := (&http3.Transport{}).NewClientConn(qc).RoundTrip(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if _, err = io.Copy(io.Discard, resp.Body); err != nil {
		return err
	}
	return withFD(udp, func(fd int) (err error) {
		s.id, err = c.k.sessionNew(c.ifindex, fd, keys, remote)
		return err
	})
}

func (c *client) connectTCP(ctx context.Context, s *session) (err error) {
	conn, err := inPhysical(func() (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, "tcp4", netip.AddrPortFrom(c.cfg.Server, port).String())
	})
	if err != nil {
		return err
	}
	tcp := conn.(*net.TCPConn)
	defer tcp.Close()
	deadline, _ := ctx.Deadline()
	tcp.SetDeadline(deadline)

	tc := tls.Client(tcp, clientTLSConfig(c.cfg, "http/1.1"))
	if err = tc.HandshakeContext(ctx); err != nil {
		return err
	}
	req, keys, err := c.authRequest(ctx, tc.ConnectionState())
	if err != nil {
		return err
	}
	if err = req.Write(tc); err != nil {
		return err
	}
	resp, err := http.ReadResponse(bufio.NewReader(tc), req)
	if err != nil {
		return err
	}
	// Reads exactly Content-Length bytes; nothing from the data plane is on the wire yet.
	if _, err = io.Copy(io.Discard, resp.Body); err != nil {
		return err
	}
	s.id, err = installTCP(c.k, c.ifindex, tcp, keys, c.cfg.Up, c.cfg.Down)
	return err
}
