package main

import (
	"bufio"
	"context"
	"crypto/tls"
	"fmt"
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
	overlap    = 10 * time.Second // minimum time to keep the replaced session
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
	id        uint32
	transport uint8
}

type client struct {
	cfg     *ClientConfig
	k       *kernel
	ifindex int
	psk     psk
	stopDNS func()

	cur, prev  session        // prev.id == 0: none
	since      time.Time      // when cur was promoted
	hist       []sessionStats // cur's last window+1 samples
	txAtLastRx uint64         // TX count when we last saw authenticated UDP traffic
	udpAt      time.Time      // next UDP trial while on TCP
	backoff    time.Duration
}

func runClient(path string) error {
	cfg := &ClientConfig{}
	if _, err := toml.DecodeFile(path, cfg); err != nil {
		return err
	}
	c := &client{cfg: cfg}
	var err error
	if c.psk, err = parsePSK(cfg.PSK); err != nil {
		return err
	}
	reload := make(chan os.Signal, 1)
	signal.Notify(reload, syscall.SIGHUP)
	defer signal.Stop(reload)
	if err := c.applyMode(); err != nil {
		return err
	}
	// Apply mode changes even while the transport loop is reconnecting.
	go func() {
		for range reload {
			if err := c.applyMode(); err != nil {
				log.Fatal(err)
			}
		}
	}()
	if c.k, err = openKernel(); err != nil {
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
		case c.prev.id:
		default:
			c.drop(x.id) // a previous process's session
		}
	}

	now := time.Now()
	t := c.cur.transport
	udp := t == transportUDP
	bad := udp && !dead && c.degraded(s)
	trial := udp && c.prev.transport == transportTCP
	var why string
	switch {
	case trial && (dead || bad):
		log.Print("udp trial failed, back to tcp")
		return c.promote(c.prev)
	case dead:
		log.Printf("%s session lost (state %d, %v), reconnecting", transportName[t], s.state, s.err)
		return c.promote(c.connectAny(t))
	case bad:
		t, why = transportTCP, "udp degraded, switching to tcp"
	case s.state == stateRotate || s.rxPackets+s.rxLost >= 1<<26:
		why = "rotating " + transportName[t] + " session"
	case c.prev.id != 0 && now.Sub(c.since) >= overlap:
		if trial {
			if s.rxPackets == 0 {
				return nil // an idle handshake hasn't tested the data path
			}
			log.Print("udp trial succeeded")
		}
		c.drop(c.prev.id)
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
			c.scheduleUDP(time.Now())
		}
		return nil
	}
	log.Print(why)
	return c.promote(next)
}

func (c *client) scheduleUDP(now time.Time) {
	// Surviving the overlap isn't recovery: a flaky UDP path can relapse
	// minutes later. Time spent on TCP must not erase that history either.
	if c.cur.transport == transportUDP && now.Sub(c.since) >= maxBackoff {
		c.backoff = 0
	}
	c.backoff = min(max(minBackoff, 2*c.backoff), maxBackoff)
	c.udpAt = now.Add(c.backoff)
}

func (c *client) degraded(b sessionStats) bool {
	if len(c.hist) == 0 || b.rxPackets != c.hist[len(c.hist)-1].rxPackets {
		c.txAtLastRx = b.txPackets
	}
	c.hist = append(c.hist[max(0, len(c.hist)-window):], b)
	if len(c.hist) <= window {
		return false
	}
	a := c.hist[0]
	rx, tx := int64(b.rxPackets-a.rxPackets), b.txPackets-a.txPackets
	lost := int64(b.rxLost - a.rxLost)
	// Sparse traffic may never send ten packets in one window. Give two
	// unanswered sends a full window to get a reply; one lost heartbeat is fine.
	return rx+lost >= 200 && lost*5 > rx+lost || rx == 0 && (tx >= 10 || a.txPackets >= c.txAtLastRx+2)
}

// promote makes s the session the device sends on and keeps the one it
// replaces for the overlap. Rotation, the TCP switch, the UDP trial and its
// fallback are all this.
func (c *client) promote(s session) error {
	if err := c.k.devSet(c.ifindex, s.id); err != nil {
		return err
	}
	if c.prev.id != 0 && c.prev.id != s.id {
		c.drop(c.prev.id)
	}
	now := time.Now()
	if s.transport == transportTCP && c.cur.transport != transportTCP {
		c.scheduleUDP(now)
	}
	c.prev, c.cur, c.since, c.hist = c.cur, s, now, nil
	return nil
}

func (c *client) drop(id uint32) {
	if err := c.k.sessionDel(c.ifindex, id); err != nil {
		log.Printf("delete session %d: %v", id, err)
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
	req, err := http.NewRequestWithContext(ctx, "GET", "https://"+c.cfg.SNI+"/", nil)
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
	remote := netip.AddrPortFrom(c.cfg.Server, port)
	qc, err := (&quic.Transport{Conn: udp}).Dial(ctx, net.UDPAddrFromAddrPort(remote),
		clientTLSConfig(c.cfg, "h3"), nil)
	if err != nil {
		udp.Close()
		return err
	}
	// quic-go can still answer late packets for three probe timeouts after
	// Context is done (RFC 9000 §10.2). Closing the port first sends ICMP instead.
	context.AfterFunc(qc.Context(), func() {
		rtt := qc.ConnectionStats()
		pto := rtt.SmoothedRTT + max(4*rtt.MeanDeviation, time.Millisecond)
		time.Sleep(3 * pto)
		udp.Close()
	})
	defer func() {
		if err != nil {
			qc.CloseWithError(0, "")
		}
	}()
	req, keys, err := c.authRequest(ctx, qc.ConnectionState().TLS)
	if err != nil {
		return err
	}
	resp, err := (&http3.Transport{}).NewClientConn(qc).RoundTrip(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusNoContent {
		return fmt.Errorf("server did not accept tunnel session: %s", resp.Status)
	}
	s.id, err = c.k.installUDP(c.ifindex, udp, keys, remote)
	return err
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
	if resp.StatusCode != http.StatusNoContent {
		return fmt.Errorf("server did not accept tunnel session: %s", resp.Status)
	}
	s.id, err = c.k.installTCP(c.ifindex, tcp, keys, c.cfg.Up, c.cfg.Down)
	return err
}
