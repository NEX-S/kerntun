package main

import (
	"bytes"
	"context"
	"encoding/binary"
	"io"
	"net"
	"testing"
	"time"

	"golang.org/x/net/dns/dnsmessage"
)

func TestDNSDirect(t *testing.T) {
	p := dnsProxy{domains: map[string]bool{"cn.test": true}}
	for name, want := range map[string]bool{
		"cn.test.": true, "a.b.CN.Test.": true,
		"notcn.test.": false, "cn.test.net.": false, ".": false,
	} {
		n := dnsmessage.MustNewName(name)
		if p.direct(&n) != want {
			t.Errorf("direct(%q) should be %t", name, want)
		}
	}
}

func TestDNSForwardAndStop(t *testing.T) {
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
	next := make(chan net.Conn, 1)
	dialing := make(chan struct{})
	late, peer := net.Pipe()
	defer peer.Close()
	p := dnsProxy{
		domains: map[string]bool{"cn.test": true},
		fail:    func(err error) { t.Error(err) },
		dial: func(ctx context.Context, network string, direct bool) (net.Conn, error) {
			if network == "udp" {
				if !direct {
					return nil, net.ErrClosed
				}
				close(dialing)
				<-ctx.Done()
				return late, nil
			}
			if !direct {
				t.Error("expected direct TCP")
			}
			select {
			case upstream := <-next:
				return upstream, nil
			default:
				t.Error("unexpected extra DNS dial")
				return nil, net.ErrClosed
			}
		},
	}
	stop := p.serve(udp, tcp)
	defer stop()
	client, err := net.Dial("tcp4", tcp.Addr().String())
	must(err)
	defer client.Close()
	deadline := time.Now().Add(2 * time.Second)
	must(client.SetDeadline(deadline))
	q := dnsmessage.Message{Questions: []dnsmessage.Question{{
		Name: dnsmessage.MustNewName("a.CN.test."), Type: dnsmessage.TypeA, Class: dnsmessage.ClassINET,
	}}}
	wire, err := q.Pack()
	must(err)
	frame := append(binary.BigEndian.AppendUint16(nil, uint16(len(wire))), wire...)
	query := func() net.Conn {
		t.Helper()
		upstream, resolver := net.Pipe()
		t.Cleanup(func() { resolver.Close() })
		must(resolver.SetDeadline(deadline))
		next <- upstream
		_, err := client.Write(frame)
		must(err)
		got := make([]byte, len(frame))
		_, err = io.ReadFull(resolver, got)
		must(err)
		if !bytes.Equal(got, frame) {
			t.Fatal("DNS query changed in transit")
		}
		return resolver
	}

	exchange := func(reply, want []byte) {
		t.Helper()
		resolver := query()
		_, err := resolver.Write(reply)
		must(err)
		resolver.Close()
		got := make([]byte, len(want))
		_, err = io.ReadFull(client, got)
		must(err)
		if !bytes.Equal(got, want) {
			t.Fatalf("unexpected forwarded reply (%d bytes)", len(got))
		}
	}

	// The worker must keep query and reply buffers separate across requests.
	reply := bytes.Clone(frame)
	reply[4] |= 0x80
	servfail := bytes.Clone(reply)
	servfail[5] = 2
	partial := []byte{0, 42, 1, 2, 3, 4}
	exchange(partial, servfail)
	exchange(partial, servfail)
	large := append(bytes.Clone(reply), bytes.Repeat([]byte{0x5a}, 65537-len(reply))...)
	binary.BigEndian.PutUint16(large, 65535)
	exchange(large, large)
	exchange(reply, reply)

	// A failed tunnel dial must return SERVFAIL without trying the direct path.
	datagram, err := net.Dial("udp4", udp.LocalAddr().String())
	must(err)
	defer datagram.Close()
	must(datagram.SetDeadline(deadline))
	q.Questions[0].Name = dnsmessage.MustNewName("notcn.test.")
	unlisted, err := q.Pack()
	must(err)
	_, err = datagram.Write(unlisted)
	must(err)
	q.Response, q.RCode = true, dnsmessage.RCodeServerFailure
	want, err := q.Pack()
	must(err)
	got := make([]byte, 512)
	n, err := datagram.Read(got)
	must(err)
	if !bytes.Equal(got[:n], want) {
		t.Fatalf("unexpected UDP reply: %x", got[:n])
	}

	// Stop with one direct TCP query in flight and a UDP dial completing late.
	resolver := query()
	_, err = datagram.Write(wire)
	must(err)
	select {
	case <-dialing:
	case <-time.After(time.Until(deadline)):
		t.Fatal("UDP dial not started")
	}
	stop()
	for _, conn := range []net.Conn{resolver, peer} {
		if err := conn.SetReadDeadline(time.Now()); err != io.ErrClosedPipe {
			t.Errorf("direct upstream still open when stop returned: %v", err)
		}
	}
	if _, err := client.Read(make([]byte, 1)); err != io.EOF {
		t.Errorf("TCP client not closed on stop: %v", err)
	}
}
