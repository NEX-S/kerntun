package main

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/netip"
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

func startDNS(cfg *ClientConfig) (func(), error) {
	lines, err := readLines(domainsFile)
	if err != nil {
		return nil, err
	}
	domains := make(map[string]bool, len(lines))
	for _, line := range lines {
		rest, ok := strings.CutPrefix(line, "server=/")
		domain, _, ok2 := strings.Cut(rest, "/")
		if !ok || !ok2 {
			return nil, fmt.Errorf("%s: bad line %q", domainsFile, line)
		}
		domains[domain] = true
	}
	cn, tun := netip.AddrPortFrom(cfg.CNDNS, 53).String(), netip.AddrPortFrom(cfg.DNS, 53).String()
	addr := net.JoinHostPort(cfg.Address.String(), "53")
	pc, err := net.ListenPacket("udp", addr)
	if err != nil {
		return nil, err
	}
	l, err := net.Listen("tcp", addr)
	if err != nil {
		pc.Close()
		return nil, err
	}
	ctx, cancel := context.WithCancel(context.Background())
	var tunnel net.Dialer
	tunnel.Timeout = dnsTimeout
	tunnel.Control = func(_, _ string, c syscall.RawConn) error {
		var bindErr error
		if err := c.Control(func(fd uintptr) { bindErr = unix.BindToDevice(int(fd), "kt0") }); err != nil {
			return err
		}
		return bindErr
	}

	// answer returns the reply to q, SERVFAIL when the upstream fails.
	answer := func(network string, q []byte) []byte {
		var p dnsmessage.Parser
		if _, err := p.Start(q); err != nil {
			log.Print(err)
			return nil
		}
		question, err := p.Question()
		if err != nil {
			log.Print(err)
			return nil
		}
		listed := false
		for name := strings.TrimSuffix(strings.ToLower(question.Name.String()), "."); name != ""; {
			if domains[name] {
				listed = true
				break
			}
			_, name, _ = strings.Cut(name, ".")
		}
		var c net.Conn
		if listed {
			c, err = inPhysical(func() (net.Conn, error) {
				return (&net.Dialer{Timeout: dnsTimeout}).DialContext(ctx, network, cn)
			})
		} else {
			c, err = tunnel.DialContext(ctx, network, tun)
		}
		var a []byte
		if err == nil {
			defer c.Close()
			a, err = forward(ctx, c, network, q)
		}
		if err != nil {
			log.Print(err)
			a = q
			a[2] |= 0x80         // QR
			a[3] = a[3]&0xf0 | 2 // RCODE SERVFAIL
		}
		return a
	}

	go func() {
		buffers := sync.Pool{New: func() any { return new([65535]byte) }}
		for {
			buf := buffers.Get().(*[65535]byte)
			n, from, err := pc.ReadFrom(buf[:])
			if errors.Is(err, net.ErrClosed) {
				return
			}
			if err != nil {
				log.Fatal(err)
			}
			go func() {
				defer buffers.Put(buf)
				if _, err := pc.WriteTo(answer("udp", buf[:n]), from); err != nil {
					log.Print(err)
				}
			}()
		}
	}()
	go func() {
		for {
			c, err := l.Accept()
			if errors.Is(err, net.ErrClosed) {
				return
			}
			if err != nil {
				log.Fatal(err)
			}
			go func() {
				defer c.Close()
				stop := context.AfterFunc(ctx, func() { c.Close() })
				defer stop()
				for {
					c.SetDeadline(time.Now().Add(dnsTimeout))
					q, err := readFramed(c)
					if err != nil || writeFramed(c, answer("tcp", q)) != nil {
						return
					}
				}
			}()
		}
	}()
	return func() {
		cancel()
		pc.Close()
		l.Close()
	}, nil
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

func forward(ctx context.Context, c net.Conn, network string, q []byte) ([]byte, error) {
	stop := context.AfterFunc(ctx, func() { c.Close() })
	defer stop()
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
