package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"log"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"runtime"
	"strconv"
	"strings"

	"golang.org/x/sys/unix"
)

const (
	modeFile  = "/var/lib/kerntun/mode" // "smart" or "global"; the desktop user switches it
	chinaFile = "/var/lib/kerntun/china.txt"
)

// run executes one command line (split on spaces), feeding it stdin.
func run(stdin, cmdline string) error {
	f := strings.Fields(cmdline)
	cmd := exec.Command(f[0], f[1:]...)
	if stdin != "" {
		cmd.Stdin = strings.NewReader(stdin)
	}
	if out, err := cmd.CombinedOutput(); err != nil {
		return fmt.Errorf("%s: %w: %s", cmdline, err, bytes.TrimSpace(out))
	}
	return nil
}

func sh(cmdlines ...string) error {
	for _, c := range cmdlines {
		if err := run("", c); err != nil {
			return err
		}
	}
	return nil
}

// The outer sockets live in physical. No endpoint exception belongs here.
func guard(smart bool) error {
	exits := `"kt0"`
	if smart {
		exits += `, "kv0"`
	}
	return run(fmt.Sprintf(`destroy table inet kerntun_guard
table inet kerntun_guard {
  chain output { type filter hook output priority filter; policy drop;
    oifname { "lo", %[1]s } accept
  }
  chain forward { type filter hook forward priority filter; policy drop;
    oifname { %[1]s } accept
    iifname { %[1]s } ct direction reply ct state established,related meta oifkind { "bridge", "veth" } accept
  }
}
`, exits), "nft -f -")
}

func (c *client) applyMode(initial bool) error {
	data, err := os.ReadFile(modeFile)
	if err != nil {
		return err
	}
	mode := strings.TrimSpace(string(data))
	smart := mode == "smart"
	if !smart {
		if err := guard(false); err != nil {
			return err
		}
		// The direct resolver owns sockets in physical, independent of kv0.
		if c.stopDNS != nil {
			c.stopDNS()
			c.stopDNS = nil
		}
		if mode != "global" {
			return fmt.Errorf("invalid mode %q", mode)
		}
	}
	ifaces, err := net.Interfaces()
	if err != nil {
		return err
	}
	var hasTunnel, hasBypass bool
	for _, ifc := range ifaces {
		hasTunnel = hasTunnel || ifc.Name == "kt0"
		hasBypass = hasBypass || ifc.Name == "kv0"
	}
	if !smart && hasBypass {
		if err := sh("ip link del kv0"); err != nil {
			return err
		}
	}
	if initial {
		var create string
		if !hasTunnel {
			create = "link add kt0 type kerntun\n"
		}
		if err := run(create+"addr replace "+c.cfg.Address.String()+" peer "+serverInner+" dev kt0\n"+
			"link set kt0 up\nroute replace default dev kt0\n", "ip -batch -"); err != nil {
			return err
		}
		if err := cake("kt0", c.cfg.Up); err != nil {
			return err
		}
	}
	dns := c.cfg.DNS
	if smart {
		if err := setupBypass(c.cfg, hasBypass); err != nil {
			return err
		}
		if c.stopDNS == nil {
			if c.stopDNS, err = c.startDNS(); err != nil {
				return err
			}
		}
		dns = c.cfg.Address
	}
	if err := sh("resolvectl dns kt0 "+dns.String(), "resolvectl domain kt0 ~.",
		"resolvectl llmnr kt0 no", "resolvectl mdns kt0 no", "resolvectl flush-caches"); err != nil {
		return err
	}
	if smart {
		if err := guard(true); err != nil {
			return err
		}
	}
	c.mode = mode
	return nil
}

func setupBypass(cfg *ClientConfig, exists bool) error {
	china, err := os.ReadFile(chinaFile)
	if err != nil {
		return err
	}
	nft, routes := bypassRules(cfg.Server, china)
	if err := run(nft, "ip netns exec physical nft -f -"); err != nil {
		return err
	}
	if !exists {
		if err := sh("ip link add kv0 type veth peer name kv1 netns physical"); err != nil {
			return err
		}
	}
	if err := sh("ip netns exec physical sysctl -w net.ipv4.ip_forward=1"); err != nil {
		return err
	}
	if err := run("addr replace 10.98.0.1/30 dev kv1\nlink set kv1 up\n", "ip -n physical -batch -"); err != nil {
		return err
	}
	return run(routes, "ip -batch -")
}

func bypassRules(server netip.Addr, china []byte) (string, string) {
	const head = `add table inet kerntun
delete table inet kerntun
table inet kerntun {
  set direct4 { type ipv4_addr; flags interval; auto-merge; elements = { `
	const tail = ` } }
  chain input { type filter hook input priority 0;
    iifname "kv1" drop
  }
  chain forward { type filter hook forward priority 0; policy drop;
    iifname "kv1" ip saddr 10.98.0.2 ip daddr @direct4 accept
    oifname "kv1" ct state established,related accept
  }
  chain postrouting { type nat hook postrouting priority srcnat;
    iifname "kv1" masquerade
  }
}
`
	const replace = "route replace "
	const via = " via 10.98.0.1 dev kv0 proto 98 metric 4294967295\n"

	// Allow for a separator and one route per line, plus the fixed rules.
	var nft, routes strings.Builder
	lines := bytes.Count(china, []byte{'\n'})
	nft.Grow(len(china) + lines + 1024)
	routes.Grow(len(china) + lines*(len(replace)+len(via)) + 512)
	nft.WriteString(head)
	routes.WriteString("addr replace 10.98.0.2/30 dev kv0\nlink set kv0 up\nroute flush dev kv0 proto 98\n")

	add := func(prefix string) {
		if nft.Len() > len(head) {
			nft.WriteString(", ")
		}
		nft.WriteString(prefix)
		routes.WriteString(replace)
		routes.WriteString(prefix)
		routes.WriteString(via)
	}
	add("10.0.0.0/8")
	add("172.16.0.0/12")
	add("192.168.0.0/16")
	add(server.String() + "/32")
	for line := range bytes.Lines(china) {
		if p := bytes.TrimSpace(line); len(p) != 0 && p[0] != '#' {
			add(string(p))
		}
	}
	nft.WriteString(tail)
	return nft.String(), routes.String()
}

// Sockets stay in physical after the calling thread returns to its own namespace.
func inPhysical[T any](c *client, dial func() (T, error)) (v T, err error) {
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	if err = unix.Setns(int(c.physical.Fd()), unix.CLONE_NEWNET); err != nil {
		return v, err
	}
	defer func() {
		if err := unix.Setns(int(c.home.Fd()), unix.CLONE_NEWNET); err != nil {
			log.Fatalf("restore network namespace: %v", err)
		}
	}()
	return dial()
}

func cake(dev string, mbit int) error {
	return sh(fmt.Sprintf("tc qdisc replace dev %s root cake bandwidth %dmbit overhead 54", dev, mbit))
}

func setupServer(cfg *ServerConfig, peers []*peer) error {
	data, err := exec.Command("ip", "-j", "link", "show", "type", "kerntun").Output()
	if err != nil {
		return err
	}
	var devices []struct{ Ifname string }
	if err := json.Unmarshal(data, &devices); err != nil {
		return err
	}
	var links strings.Builder
	for _, dev := range devices {
		n, ok := strings.CutPrefix(dev.Ifname, "kt-")
		if _, err := strconv.ParseUint(n, 10, 8); ok && err == nil {
			fmt.Fprintf(&links, "link del %s\n", dev.Ifname)
		}
	}
	for _, p := range peers {
		fmt.Fprintf(&links, "link add %s type kerntun\naddr add %s/32 peer %s/32 dev %s\nlink set %s up\n",
			p.dev, serverInner, p.address, p.dev, p.dev)
	}
	if err := run(links.String(), "ip -batch -"); err != nil {
		return err
	}
	if err := sh("sysctl -w net.ipv4.ip_forward=1"); err != nil {
		return err
	}
	// The server's configured bandwidth is its total egress; each client's own
	// down rate is still capped separately on its kt device during authentication.
	if err := cake(cfg.WAN, cfg.Bandwidth); err != nil {
		return err
	}
	return run(fmt.Sprintf(`add table inet kerntun
delete table inet kerntun
table inet kerntun {
  chain input { type filter hook input priority 0;
    iifname "kt-*" ip daddr 10.99.0.1 meta l4proto { udp, tcp } th dport 53 accept
    iifname "kt-*" drop
  }
  chain forward { type filter hook forward priority 0;
    # each kt device accepts only its peer's inner address as source
    iifname "kt-*" fib saddr . iif oif missing drop
    iifname "kt-*" ip daddr { 0.0.0.0/8, 10.0.0.0/8, 100.64.0.0/10, 127.0.0.0/8, 169.254.0.0/16,
                              172.16.0.0/12, 192.168.0.0/16, 224.0.0.0/4, 240.0.0.0/4 } drop
    iifname "kt-*" oifname %[1]q accept
    oifname "kt-*" ct state established,related accept
    iifname "kt-*" drop
    oifname "kt-*" drop
  }
  chain postrouting { type nat hook postrouting priority srcnat;
    iifname "kt-*" oifname %[1]q masquerade
  }
}
`, cfg.WAN), "nft -f -")
}

// wanAddr returns the first IPv4 address of the WAN interface, where the server listens.
func wanAddr(name string) (netip.Addr, error) {
	ifc, err := net.InterfaceByName(name)
	if err != nil {
		return netip.Addr{}, err
	}
	addrs, err := ifc.Addrs()
	if err != nil {
		return netip.Addr{}, err
	}
	for _, a := range addrs {
		if ip, ok := netip.AddrFromSlice(a.(*net.IPNet).IP.To4()); ok {
			return ip, nil
		}
	}
	return netip.Addr{}, fmt.Errorf("%s has no IPv4 address", name)
}
