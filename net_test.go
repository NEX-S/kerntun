package main

import (
	"net/netip"
	"strings"
	"testing"
)

func TestBypassRules(t *testing.T) {
	const china = "  # ignored\r\n\n 192.0.2.0/24 \r\n198.51.100.1/32"
	nft, routes, err := bypassRules(netip.MustParseAddr("203.0.113.1"), china, true)
	if err != nil {
		t.Fatal(err)
	}
	const want = "10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16, 203.0.113.1/32, 192.0.2.0/24, 198.51.100.1/32"
	if !strings.Contains(nft, "elements = { "+want+" }") {
		t.Fatalf("unexpected direct set:\n%s", nft)
	}
	_, batch, ok := strings.Cut(routes, "\nroute flush dev kv0 proto 98\n")
	if !ok {
		t.Fatalf("missing scoped route flush:\n%s", routes)
	}
	for prefix := range strings.SplitSeq(want, ", ") {
		batch, ok = strings.CutPrefix(batch, "route replace "+prefix+" via 10.98.0.1 dev kv0 proto 98 metric 4294967295\n")
		if !ok {
			t.Fatalf("expected route for %s:\n%s", prefix, routes)
		}
	}
	if batch != "" {
		t.Fatalf("unexpected routes:\n%s", batch)
	}
}

func TestInvalidBypassList(t *testing.T) {
	for _, line := range []string{"not-a-prefix", "2001:db8::/32", "192.0.2.0/24 extra"} {
		if _, _, err := bypassRules(netip.MustParseAddr("203.0.113.1"), line, false); err == nil {
			t.Fatalf("accepted invalid prefix %q", line)
		}
	}
}
