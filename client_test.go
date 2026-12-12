package main

import "testing"

func TestUDPHealth(t *testing.T) {
	var c client
	s := sessionStats{ID: 1, RX: 100, Next: 102}
	for range window {
		if c.degraded(s) {
			t.Fatal("idle session degraded")
		}
	}
	s.RX, s.Next = 260, 302
	if c.degraded(s) {
		t.Fatal("exactly 20% loss triggered a switch")
	}
	s.Next++
	if !c.degraded(s) {
		t.Fatal("more than 20% loss went undetected")
	}
	s.RX++ // A late arrival fills a hole without advancing the high-water mark.
	if c.degraded(s) {
		t.Fatal("late arrival not counted")
	}
}

func TestUDPUpstreamLoss(t *testing.T) {
	var c client
	s := sessionStats{ID: 1, PeerRX: 1000, PeerNext: 1200}
	for range window {
		c.degraded(s)
	}
	s.RX, s.Next = 300, 300
	s.PeerRX, s.PeerNext = 1140, 1400
	if !c.degraded(s) {
		t.Fatal("healthy downlink hid 30% upstream loss")
	}
}

func TestUDPMTU(t *testing.T) {
	var c client
	s := sessionStats{ID: 1}
	for range window {
		s.RX++
		s.Next++
		s.Missed++
		if c.degraded(s) {
			t.Fatal("premature switch")
		}
	}
	s.Missed++
	if !c.degraded(s) {
		t.Fatal("small packets hid a full-size black hole")
	}
}
