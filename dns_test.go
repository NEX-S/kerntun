package main

import (
	"context"
	"io"
	"net"
	"testing"
	"time"

	"golang.org/x/net/dns/dnsmessage"
)

func TestStopDNS(t *testing.T) {
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	udp, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	must(err)
	defer udp.Close()
	tcp, err := net.ListenTCP("tcp4", &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)})
	must(err)
	defer tcp.Close()
	upstream, resolver := net.Pipe()
	defer resolver.Close()
	p := dnsProxy{
		domains: map[string]bool{"cn.test": true},
		dial: func(_ context.Context, network string, direct bool) (net.Conn, error) {
			if !direct || network != "tcp" {
				t.Errorf("expected direct TCP, got %s direct=%t", network, direct)
			}
			return upstream, nil
		},
	}
	stop := p.serve(udp, tcp)
	defer stop()
	client, err := net.Dial("tcp4", tcp.Addr().String())
	must(err)
	defer client.Close()
	deadline := time.Now().Add(2 * time.Second)
	must(client.SetDeadline(deadline))
	must(resolver.SetDeadline(deadline))
	q := dnsmessage.Message{Questions: []dnsmessage.Question{{
		Name: dnsmessage.MustNewName("a.CN.test."), Type: dnsmessage.TypeA, Class: dnsmessage.ClassINET,
	}}}
	wire, err := q.Pack()
	must(err)
	must(writeFramed(client, wire))
	_, err = readFramed(resolver)
	must(err)

	// Stop while the direct resolver still owes us a response.
	stop()
	if err := resolver.SetReadDeadline(time.Now()); err != io.ErrClosedPipe {
		t.Errorf("direct upstream still open when stop returned: %v", err)
	}
	if _, err := client.Read(make([]byte, 1)); err != io.EOF {
		t.Errorf("TCP client not closed on stop: %v", err)
	}
}
