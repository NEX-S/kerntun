package main

import (
	"bufio"
	"context"
	"crypto/tls"
	"encoding/base64"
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
	"golang.org/x/sys/unix"
)

const (
	overlap    = 10 * time.Second // minimum time to keep the replaced session
	window     = 5                // seconds of stats the UDP health check looks at
	minBackoff = time.Minute
	maxBackoff = 30 * time.Minute
)

// session is one authenticated outer connection and its kernel session.
type session struct {
	id      uint32
	network string
}

type client struct {
	cfg            *ClientConfig
	k              *kernel
	mode           string
	stopDNS        func()
	home, physical *os.File

	cur, prev session   // prev.id == 0: none
	since     time.Time // when cur was promoted
	hist      [window]sessionStats
	udpAt     time.Time // next UDP trial while on TCP
	backoff   time.Duration
}

func runClient(path string) error {
	cfg := &ClientConfig{}
	if _, err := toml.DecodeFile(path, cfg); err != nil {
		return err
	}
	if cfg.PSK == nil {
		return fmt.Errorf("%s: missing psk", path)
	}
	k, err := openKernel()
	if err != nil {
		return err
	}
	c := &client{cfg: cfg, k: k}
	if c.home, err = os.Open("/proc/self/ns/net"); err != nil {
		return err
	}
	defer c.home.Close()
	if c.physical, err = os.Open("/run/netns/physical"); err != nil {
		return err
	}
	defer c.physical.Close()

	reload := make(chan os.Signal, 1)
	signal.Notify(reload, syscall.SIGHUP)
	defer signal.Stop(reload)
	if err := c.applyMode(true); err != nil {
		return err
	}
	// A slow handshake must not stall a switch to global.
	started := make(chan struct{})
	go c.maintain(started)
	for {
		select {
		case <-started:
			started = nil
		case <-reload:
			if started == nil {
				var ts unix.Timespec
				if err := unix.ClockGettime(unix.CLOCK_MONOTONIC, &ts); err != nil {
					return err
				}
				if err := notify(fmt.Sprintf("RELOADING=1\nMONOTONIC_USEC=%d", ts.Nano()/1000)); err != nil {
					return err
				}
			}
			if err := c.applyMode(false); err != nil {
				return err
			}
			if started != nil {
				continue
			}
		}
		if err := notify("READY=1\nSTATUS=" + c.mode); err != nil {
			return err
		}
	}
}

func (c *client) maintain(started chan<- struct{}) {
	if err := c.promote(c.connectAny("udp")); err != nil {
		log.Fatal(err)
	}
	close(started)
	for {
		if err := c.tick(); err != nil {
			log.Fatal(err)
		}
		time.Sleep(time.Second)
	}
}

func notify(message string) error {
	addr := os.Getenv("NOTIFY_SOCKET")
	if addr == "" {
		return nil // not started by systemd
	}
	c, err := net.Dial("unixgram", addr)
	if err != nil {
		return err
	}
	defer c.Close()
	_, err = c.Write([]byte(message))
	return err
}

func (c *client) tick() error {
	sessions, err := c.k.devGet("kt0")
	if err != nil {
		return err
	}
	var s, prev sessionStats
	for _, x := range sessions {
		switch x.ID {
		case c.cur.id:
			s = x
		case c.prev.id:
			prev = x
		default:
			c.drop(x.ID) // a previous process's session
		}
	}

	now := time.Now()
	t := c.cur.network
	udp := t == "udp"
	dead := !s.alive()
	bad := udp && !dead && c.degraded(s)
	trial := udp && c.prev.network == "tcp"
	var why string
	switch {
	case trial && prev.alive() && (dead || bad):
		log.Print("udp trial failed, back to tcp")
		return c.promote(c.prev)
	case dead:
		log.Printf("%s session lost (tx %d, errno %d), reconnecting", t, s.TX, s.Errno)
		return c.promote(c.connectAny(t))
	case bad:
		t, why = "tcp", "udp degraded, switching to tcp"
	case max(s.TX, s.Next) >= s.Limit/2:
		why = "rotating " + t + " session"
	case c.prev.id != 0 && now.Sub(c.since) >= overlap:
		if trial {
			if s.PeerNext == 0 {
				return nil // an idle handshake hasn't tested the data path
			}
			log.Print("udp trial succeeded")
		}
		c.drop(c.prev.id)
		c.prev = session{}
		return nil
	case !udp && now.After(c.udpAt):
		t, why = "udp", "udp trial"
	default:
		return nil
	}
	next, err := c.connect(t)
	if err != nil {
		log.Printf("connect %s: %v", t, err)
		// After a server restart the UDP route may work but its keys are gone.
		if bad && s.Missed > window {
			return c.promote(c.connectAny("udp"))
		}
		if t == "udp" && !udp {
			c.scheduleUDP(time.Now())
		}
		return nil
	}
	log.Print(why)
	return c.promote(next)
}

func (s sessionStats) alive() bool {
	return s.ID != 0 && s.Errno == 0 && max(s.TX, s.Next) < s.Limit
}

func (c *client) scheduleUDP(now time.Time) {
	// Surviving the overlap isn't recovery: a flaky UDP path can relapse
	// minutes later. Time spent on TCP must not erase that history either.
	if c.cur.network == "udp" && now.Sub(c.since) >= maxBackoff {
		c.backoff = 0
	}
	c.backoff = min(max(minBackoff, 2*c.backoff), maxBackoff)
	c.udpAt = now.Add(c.backoff)
}

func lossy(received, expected uint32) bool {
	return expected >= 200 && received*5 < expected*4
}

func (c *client) degraded(b sessionStats) bool {
	if b.Missed > window {
		return true
	}
	a := c.hist[0]
	copy(c.hist[:], c.hist[1:])
	c.hist[window-1] = b
	if a.ID == 0 {
		return false
	}
	return lossy(b.RX-a.RX, b.Next-a.Next) ||
		lossy(b.PeerRX-a.PeerRX, b.PeerNext-a.PeerNext)
}

// Keep the replaced session for late packets and UDP trial rollback.
func (c *client) promote(s session) error {
	if err := c.k.set("kt0", cmdDevSet, attrSessionID, s.id); err != nil {
		return err
	}
	if c.prev.id != 0 && c.prev.id != s.id {
		c.drop(c.prev.id)
	}
	now := time.Now()
	if s.network == "tcp" && c.cur.network != "tcp" {
		c.scheduleUDP(now)
	}
	c.prev, c.cur, c.since, c.hist = c.cur, s, now, [window]sessionStats{}
	return nil
}

func (c *client) drop(id uint32) {
	if err := c.k.sessionDel("kt0", id); err != nil {
		log.Printf("delete session %d: %v", id, err)
	}
}

func (c *client) connectAny(first string) session {
	order := [2]string{"udp", "tcp"}
	if first == "tcp" {
		order[0], order[1] = order[1], order[0]
	}
	for {
		for _, t := range order {
			s, err := c.connect(t)
			if err == nil {
				log.Printf("connected over %s", t)
				return s
			}
			log.Printf("connect %s: %v", t, err)
		}
		time.Sleep(5 * time.Second)
	}
}

func (c *client) connect(network string) (session, error) {
	timeout, dial := 10*time.Second, c.connectTCP
	if network == "udp" {
		timeout, dial = 3*time.Second, c.connectUDP
	}
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	id, err := dial(ctx)
	return session{id, network}, err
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
	sid := base64.RawURLEncoding.EncodeToString(c.cfg.PSK.tag(ekm))
	req.Header.Set("Cookie", "sid="+sid+"; down="+strconv.Itoa(c.cfg.Down))
	return req, c.cfg.PSK.keys(ekm, false), nil
}

func (c *client) connectUDP(ctx context.Context) (id uint32, err error) {
	udp, err := inPhysical(c, func() (*net.UDPConn, error) { return net.ListenUDP("udp4", nil) })
	if err != nil {
		return 0, err
	}
	remote := netip.AddrPortFrom(c.cfg.Server, port)
	qc, err := (&quic.Transport{Conn: udp}).Dial(ctx, net.UDPAddrFromAddrPort(remote),
		clientTLSConfig(c.cfg, "h3"), nil)
	if err != nil {
		udp.Close()
		return 0, err
	}
	// quic-go can still answer late packets for three probe timeouts after
	// Context is done (RFC 9000 §10.2). Closing the port first sends ICMP instead.
	context.AfterFunc(qc.Context(), func() {
		rtt := qc.ConnectionStats()
		pto := rtt.SmoothedRTT + max(4*rtt.MeanDeviation, time.Millisecond)
		time.AfterFunc(3*pto, func() { udp.Close() })
	})
	defer func() {
		if err != nil {
			qc.CloseWithError(0, "")
		}
	}()
	req, keys, err := c.authRequest(ctx, qc.ConnectionState().TLS)
	if err != nil {
		return 0, err
	}
	resp, err := (&http3.Transport{}).NewClientConn(qc).RoundTrip(req)
	if err != nil {
		return 0, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusNoContent {
		return 0, fmt.Errorf("server did not accept tunnel session: %s", resp.Status)
	}
	return c.k.installUDP("kt0", udp, keys, remote)
}

func (c *client) connectTCP(ctx context.Context) (uint32, error) {
	tcp, err := inPhysical(c, func() (*net.TCPConn, error) {
		return (&net.Dialer{}).DialTCP(ctx, "tcp4", netip.AddrPort{}, netip.AddrPortFrom(c.cfg.Server, port))
	})
	if err != nil {
		return 0, err
	}
	defer tcp.Close()
	deadline, _ := ctx.Deadline()
	if err := tcp.SetDeadline(deadline); err != nil {
		return 0, err
	}

	tc := tls.Client(tcp, clientTLSConfig(c.cfg, "http/1.1"))
	if err := tc.HandshakeContext(ctx); err != nil {
		return 0, err
	}
	req, keys, err := c.authRequest(ctx, tc.ConnectionState())
	if err != nil {
		return 0, err
	}
	if err := req.Write(tc); err != nil {
		return 0, err
	}
	resp, err := http.ReadResponse(bufio.NewReader(tc), req)
	if err != nil {
		return 0, err
	}
	if resp.StatusCode != http.StatusNoContent {
		return 0, fmt.Errorf("server did not accept tunnel session: %s", resp.Status)
	}
	return c.k.installTCP("kt0", tcp, keys, c.cfg.Up, c.cfg.Down)
}
