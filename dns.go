package main

import (
	"encoding/binary"
	"fmt"
	"io"
	"log"
	"net"
	"net/netip"
	"strings"
	"time"

	"golang.org/x/net/dns/dnsmessage"
)

const (
	domainsFile = "/var/lib/kerntun/accelerated-domains.china.conf"
	dnsTimeout  = 5 * time.Second
)

// startDNS answers on kt0's own address, each query in its own goroutine, and
// forwards it unchanged to cn_dns for listed domains and to dns, through the
// tunnel, for everything else. Only smart mode points resolved at it; it runs in
// both modes so that a reload can switch between them.
func startDNS(cfg *ClientConfig) error {
	lines, err := readLines(domainsFile)
	if err != nil {
		return err
	}
	domains := map[string]bool{}
	for _, line := range lines {
		rest, ok := strings.CutPrefix(line, "server=/")
		domain, _, ok2 := strings.Cut(rest, "/")
		if !ok || !ok2 {
			return fmt.Errorf("%s: bad line %q", domainsFile, line)
		}
		domains[domain] = true
	}
	cn, tun := netip.AddrPortFrom(cfg.CNDNS, 53).String(), netip.AddrPortFrom(cfg.DNS, 53).String()
	addr := net.JoinHostPort(cfg.Address.String(), "53")
	pc, err := net.ListenPacket("udp", addr)
	if err != nil {
		return err
	}
	l, err := net.Listen("tcp", addr)
	if err != nil {
		return err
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
		upstream := tun
		for name := strings.TrimSuffix(strings.ToLower(question.Name.String()), "."); name != ""; {
			if domains[name] {
				upstream = cn
				break
			}
			_, name, _ = strings.Cut(name, ".")
		}
		a, err := forward(network, upstream, q)
		if err != nil {
			log.Print(err)
			a = append([]byte(nil), q...)
			a[2] |= 0x80         // QR
			a[3] = a[3]&0xf0 | 2 // RCODE SERVFAIL
		}
		return a
	}

	go func() {
		buf := make([]byte, 65535)
		for {
			n, from, err := pc.ReadFrom(buf)
			if err != nil {
				log.Fatal(err)
			}
			q := append([]byte(nil), buf[:n]...)
			go func() {
				if _, err := pc.WriteTo(answer("udp", q), from); err != nil {
					log.Print(err)
				}
			}()
		}
	}()
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				log.Fatal(err)
			}
			go func() {
				defer c.Close()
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
	return nil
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
	_, err := w.Write(append(binary.BigEndian.AppendUint16(nil, uint16(len(m))), m...))
	return err
}

func forward(network, upstream string, q []byte) ([]byte, error) {
	c, err := net.DialTimeout(network, upstream, dnsTimeout)
	if err != nil {
		return nil, err
	}
	defer c.Close()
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
	buf := make([]byte, 65535)
	n, err := c.Read(buf)
	return buf[:n], err
}
