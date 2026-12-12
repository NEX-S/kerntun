package main

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/netip"
	"os"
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
		domains[string(name)] = true
	}
	return domains, nil
}

func (c *client) startDNS() (func(), error) {
	domains, err := readDomains()
	if err != nil {
		return nil, err
	}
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
	proxy := dnsProxy{domains, c.dialDNS}
	return proxy.serve(pc, l), nil
}

type dnsProxy struct {
	domains map[string]bool
	dial    func(context.Context, string, bool) (net.Conn, error)
}

func (p dnsProxy) serve(pc *net.UDPConn, l *net.TCPListener) func() {
	ctx, cancel := context.WithCancel(context.Background())
	var workers sync.WaitGroup
	// Separate limits keep idle TCP clients from starving UDP.
	for range 16 {
		workers.Go(func() { p.serveUDP(ctx, pc) })
		workers.Go(func() { p.serveTCP(ctx, l) })
	}
	return func() {
		cancel()
		pc.Close()
		l.Close()
		workers.Wait()
	}
}

func (p dnsProxy) serveUDP(ctx context.Context, pc *net.UDPConn) {
	buf := make([]byte, 65535)
	for ctx.Err() == nil {
		n, from, err := pc.ReadFromUDPAddrPort(buf)
		if errors.Is(err, net.ErrClosed) {
			return
		}
		if err != nil {
			log.Fatal(err)
		}
		if a := p.answer(ctx, "udp", buf[:n]); a != nil {
			if _, err := pc.WriteToUDPAddrPort(a, from); err != nil && ctx.Err() == nil {
				log.Print(err)
			}
		}
	}
}

func (p dnsProxy) serveTCP(ctx context.Context, l *net.TCPListener) {
	for ctx.Err() == nil {
		conn, err := l.AcceptTCP()
		if errors.Is(err, net.ErrClosed) {
			return
		}
		if err != nil {
			log.Fatal(err)
		}
		finish := closeOnCancel(ctx, conn)
		for ctx.Err() == nil {
			conn.SetDeadline(time.Now().Add(dnsTimeout))
			q, err := readFramed(conn)
			if err != nil {
				break
			}
			if a := p.answer(ctx, "tcp", q); a == nil || writeFramed(conn, a) != nil {
				break
			}
		}
		finish()
	}
}

// If cancellation already started closing the socket, wait for it to finish.
func closeOnCancel(ctx context.Context, conn net.Conn) func() {
	done := make(chan struct{})
	stop := context.AfterFunc(ctx, func() {
		conn.Close()
		close(done)
	})
	return func() {
		if stop() {
			conn.Close()
		} else {
			<-done
		}
	}
}

func (p dnsProxy) answer(ctx context.Context, network string, q []byte) []byte {
	var parser dnsmessage.Parser
	if _, err := parser.Start(q); err != nil {
		return nil
	}
	question, err := parser.Question()
	if err != nil {
		return nil
	}
	name := strings.TrimSuffix(strings.ToLower(question.Name.String()), ".")
	for name != "" && !p.domains[name] {
		_, name, _ = strings.Cut(name, ".")
	}
	conn, err := p.dial(ctx, network, name != "")
	if err == nil {
		defer closeOnCancel(ctx, conn)()
		var a []byte
		if a, err = forward(conn, network, q); err == nil {
			return a
		}
	}
	if ctx.Err() != nil {
		return nil
	}
	log.Print(err)
	q[2] |= 0x80         // QR
	q[3] = q[3]&0xf0 | 2 // SERVFAIL
	return q
}

func bindTunnel(_, _ string, c syscall.RawConn) error {
	var bindErr error
	if err := c.Control(func(fd uintptr) { bindErr = unix.BindToDevice(int(fd), "kt0") }); err != nil {
		return err
	}
	return bindErr
}

func (c *client) dialDNS(ctx context.Context, network string, direct bool) (net.Conn, error) {
	d := net.Dialer{Timeout: dnsTimeout}
	if direct {
		return inPhysical(c, func() (net.Conn, error) {
			return d.DialContext(ctx, network+"4", netip.AddrPortFrom(c.cfg.CNDNS, 53).String())
		})
	}
	d.Control = bindTunnel
	return d.DialContext(ctx, network+"4", netip.AddrPortFrom(c.cfg.DNS, 53).String())
}

func readFramed(r io.Reader) ([]byte, error) {
	var n uint16
	if err := binary.Read(r, binary.BigEndian, &n); err != nil {
		return nil, err
	}
	m := make([]byte, n)
	_, err := io.ReadFull(r, m)
	return m, err
}

func writeFramed(w io.Writer, m []byte) error {
	frame := net.Buffers{binary.BigEndian.AppendUint16(nil, uint16(len(m))), m}
	_, err := frame.WriteTo(w)
	return err
}

func forward(c net.Conn, network string, q []byte) ([]byte, error) {
	c.SetDeadline(time.Now().Add(dnsTimeout))
	if network == "tcp" {
		if err := writeFramed(c, q); err != nil {
			return nil, err
		}
		return readFramed(c)
	}
	if _, err := c.Write(q); err != nil {
		return nil, err
	}
	// The UDP worker owns the full datagram buffer until the reply is sent.
	n, err := c.Read(q[:cap(q)])
	return q[:n], err
}
