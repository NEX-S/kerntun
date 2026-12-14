package main

import (
	"bytes"
	"context"
	"encoding/binary"
	"fmt"
	"io"
	"log"
	"net"
	"net/netip"
	"os"
	"slices"
	"strings"
	"sync"
	"syscall"
	"time"

	"golang.org/x/net/dns/dnsmessage"
	"golang.org/x/sys/unix"
)

const (
	domainsFile = "/var/lib/kerntun/accelerated-domains.china.conf"
	dnsTimeout  = 5 * time.Second
)

func readDomains() (map[string]bool, error) {
	data, err := os.ReadFile(domainsFile)
	if err != nil {
		return nil, err
	}
	domains := make(map[string]bool, bytes.Count(data, []byte{'\n'}))
	// Pack keys into blocks without keeping the rest of the file alive.
	var keys strings.Builder
	for line := range bytes.Lines(data) {
		line = bytes.TrimSpace(line)
		if len(line) == 0 || line[0] == '#' {
			continue
		}
		rest, ok := bytes.CutPrefix(line, []byte("server=/"))
		name, _, found := bytes.Cut(rest, []byte("/"))
		if !ok || !found {
			return nil, fmt.Errorf("%s: bad line %q", domainsFile, line)
		}
		if keys.Cap()-keys.Len() < len(name) {
			keys.Reset()
			keys.Grow(32 << 10)
		}
		start := keys.Len()
		keys.Write(name)
		domains[keys.String()[start:]] = true
	}
	return domains, nil
}

func (c *client) startDNS(domains map[string]bool) (func(), error) {
	addr := netip.AddrPortFrom(c.cfg.Address, 53)
	pc, err := net.ListenUDP("udp4", net.UDPAddrFromAddrPort(addr))
	if err != nil {
		return nil, err
	}
	l, err := net.ListenTCP("tcp4", net.TCPAddrFromAddrPort(addr))
	if err != nil {
		pc.Close()
		return nil, err
	}
	proxy := dnsProxy{domains: domains, dial: c.dialDNS, fail: c.fail}
	return proxy.serve(pc, l), nil
}

func (c *client) closeDNS() {
	if c.stopDNS != nil {
		c.stopDNS()
		c.stopDNS = nil
	}
}

type dnsProxy struct {
	domains map[string]bool
	dial    func(context.Context, string, bool) (net.Conn, error)
	fail    func(error)
}

type dnsSocket struct {
	mu   sync.Mutex
	conn net.Conn
}

// The worker and shutdown race to clear the slot. Only one closes the socket.
func (s *dnsSocket) set(conn net.Conn) {
	s.mu.Lock()
	old := s.conn
	s.conn = conn
	s.mu.Unlock()
	if old != nil {
		old.Close()
	}
}

func (p *dnsProxy) serve(pc *net.UDPConn, l *net.TCPListener) func() {
	ctx, cancel := context.WithCancel(context.Background())
	var workers sync.WaitGroup
	// Separate limits keep idle TCP clients from starving UDP.
	var udp, tcp, clients [16]dnsSocket
	for i := range udp {
		workers.Go(func() { p.serveUDP(ctx, pc, &udp[i]) })
		workers.Go(func() { p.serveTCP(ctx, l, &tcp[i], &clients[i]) })
	}
	return func() {
		cancel()
		pc.Close()
		l.Close()
		for i := range udp {
			udp[i].set(nil)
			tcp[i].set(nil)
			clients[i].set(nil)
		}
		workers.Wait()
	}
}

func (p *dnsProxy) serveUDP(ctx context.Context, pc *net.UDPConn, upstream *dnsSocket) {
	buf := make([]byte, 65535)
	for ctx.Err() == nil {
		n, from, err := pc.ReadFromUDPAddrPort(buf)
		if err != nil {
			if ctx.Err() == nil {
				p.fail(err)
			}
			return
		}
		if a := p.answer(ctx, upstream, "udp", buf[:n], buf); a != nil {
			if _, err := pc.WriteToUDPAddrPort(a, from); err != nil && ctx.Err() == nil {
				log.Print(err)
			}
		}
	}
}

func (p *dnsProxy) serveTCP(ctx context.Context, l *net.TCPListener, upstream, downstream *dnsSocket) {
	var q, a []byte
	for ctx.Err() == nil {
		conn, err := l.AcceptTCP()
		if err != nil {
			if ctx.Err() == nil {
				p.fail(err)
			}
			return
		}
		downstream.set(conn)
		for ctx.Err() == nil {
			conn.SetDeadline(time.Now().Add(dnsTimeout))
			q, err = readFramed(conn, q)
			if err != nil {
				break
			}
			a = p.answer(ctx, upstream, "tcp", q, a)
			if a == nil {
				break
			}
			if _, err := conn.Write(a); err != nil {
				break
			}
		}
		downstream.set(nil)
	}
}

func (p *dnsProxy) direct(n *dnsmessage.Name) bool {
	// The parser owns a copy of the name, including the root dot.
	name := n.Data[:n.Length-1]
	for i, c := range name {
		if 'A' <= c && c <= 'Z' {
			name[i] = c + ('a' - 'A')
		} else if c >= 0x80 {
			name = bytes.ToLower(name)
			break
		}
	}
	for len(name) != 0 {
		if p.domains[string(name)] {
			return true
		}
		_, name, _ = bytes.Cut(name, []byte("."))
	}
	return false
}

func (p *dnsProxy) answer(ctx context.Context, upstream *dnsSocket, network string, q, buf []byte) []byte {
	msg := q
	if network == "tcp" {
		msg = q[2:]
	}
	var parser dnsmessage.Parser
	if _, err := parser.Start(msg); err != nil {
		return nil
	}
	question, err := parser.Question()
	if err != nil {
		return nil
	}
	a, err := p.forward(ctx, upstream, network, p.direct(&question.Name), q, buf)
	if err == nil {
		return a
	}
	if ctx.Err() != nil {
		return nil
	}
	log.Print(err)
	msg[2] |= 0x80           // QR
	msg[3] = msg[3]&0xf0 | 2 // SERVFAIL
	// Keep TCP buffers distinct even after a partial upstream read.
	return append(buf[:0], q...)
}

func (p *dnsProxy) forward(ctx context.Context, upstream *dnsSocket, network string, direct bool, q, buf []byte) ([]byte, error) {
	conn, err := p.dial(ctx, network, direct)
	if err != nil {
		return nil, err
	}
	upstream.set(conn)
	defer upstream.set(nil)
	if err := ctx.Err(); err != nil { // dial may have completed after shutdown
		return nil, err
	}
	conn.SetDeadline(time.Now().Add(dnsTimeout))
	if _, err := conn.Write(q); err != nil {
		return nil, err
	}
	if network == "tcp" {
		return readFramed(conn, buf)
	}
	n, err := conn.Read(buf)
	return buf[:n], err
}

func bindTunnel(_, _ string, c syscall.RawConn) error {
	var bindErr error
	if err := c.Control(func(fd uintptr) { bindErr = unix.BindToDevice(int(fd), "kt0") }); err != nil {
		return err
	}
	return bindErr
}

func (c *client) dialDNS(ctx context.Context, network string, direct bool) (net.Conn, error) {
	var d net.Dialer
	dial := func(ip netip.Addr) (net.Conn, error) {
		addr := netip.AddrPortFrom(ip, 53)
		if network == "tcp" {
			d.Timeout = dnsTimeout // Only TCP waits for a handshake.
			return d.DialTCP(ctx, "tcp4", netip.AddrPort{}, addr)
		}
		return d.DialUDP(ctx, "udp4", netip.AddrPort{}, addr)
	}
	if direct {
		return inPhysical(c, func() (net.Conn, error) { return dial(c.cfg.CNDNS) })
	}
	d.Control = bindTunnel
	return dial(c.cfg.DNS)
}

// Keep the length prefix so both hops can write the frame unchanged.
func readFramed(r io.Reader, buf []byte) ([]byte, error) {
	header := slices.Grow(buf[:0], 2)[:2]
	if _, err := io.ReadFull(r, header); err != nil {
		return header, err
	}
	n := int(binary.BigEndian.Uint16(header))
	frame := slices.Grow(header, n)[:2+n]
	_, err := io.ReadFull(r, frame[2:])
	return frame, err
}
