package main

import (
	"bytes"
	"fmt"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"runtime"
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
	cmd.Stdin = strings.NewReader(stdin)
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

func ifindex(name string) (int, error) {
	ifc, err := net.InterfaceByName(name)
	if err != nil {
		return 0, err
	}
	return ifc.Index, nil
}

// readLines returns the non-empty, non-# lines of a file; the upstream domain
// list keeps disabled entries as # comments.
func readLines(path string) ([]string, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	all := strings.Split(string(b), "\n")
	lines := all[:0]
	for _, l := range all {
		if l = strings.TrimSpace(l); l != "" && l[0] != '#' {
			lines = append(lines, l)
		}
	}
	return lines, nil
}

func (c *client) applyMode() error {
	mode, err := os.ReadFile(modeFile)
	if err != nil {
		return err
	}
	smart := strings.TrimSpace(string(mode)) == "smart"
	ifaces, err := net.Interfaces()
	if err != nil {
		return err
	}
	var hasTunnel, hasBypass bool
	for _, ifc := range ifaces {
		hasTunnel = hasTunnel || ifc.Name == "kt0"
		hasBypass = hasBypass || ifc.Name == "kv0"
	}
	// Unplug the direct path before touching the tunnel, resolver or routes.
	// Deleting the veth pair also removes the routes that refer to it.
	if !smart && hasBypass {
		if err := sh("ip link del kv0"); err != nil {
			return err
		}
	}
	if c.ifindex == 0 {
		if !hasTunnel {
			if err := sh("ip link add kt0 type kerntun"); err != nil {
				return err
			}
		}
		if err := sh("sysctl -w net.ipv6.conf.kt0.disable_ipv6=1",
			"ip addr replace "+c.cfg.Address.String()+" peer "+serverInner+" dev kt0",
			"ip link set kt0 up", "ip route replace default dev kt0"); err != nil {
			return err
		}
		if err := cake("kt0", c.cfg.Up); err != nil {
			return err
		}
		if c.ifindex, err = ifindex("kt0"); err != nil {
			return err
		}
	}
	dns := c.cfg.DNS
	if smart {
		if err := setupBypass(c.cfg, hasBypass); err != nil {
			return err
		}
		if c.stopDNS == nil {
			if c.stopDNS, err = startDNS(c.cfg); err != nil {
				return err
			}
		}
		dns = c.cfg.Address
	}
	if err := sh("resolvectl dns kt0 " + dns.String()); err != nil {
		return err
	}
	if !smart && c.stopDNS != nil {
		c.stopDNS()
		c.stopDNS = nil
	}
	return sh("resolvectl domain kt0 ~.", "resolvectl llmnr kt0 no",
		"resolvectl mdns kt0 no", "resolvectl flush-caches")
}

func setupBypass(cfg *ClientConfig, exists bool) error {
	china, err := readLines(chinaFile)
	if err != nil {
		return err
	}
	direct := append([]string{"10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", cfg.Server.String() + "/32"}, china...)
	nft := fmt.Sprintf(`add table inet kerntun
delete table inet kerntun
table inet kerntun {
  set direct4 { type ipv4_addr; flags interval; auto-merge; elements = { %s } }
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
`, strings.Join(direct, ", "))
	if err := run(nft, "ip netns exec physical nft -f -"); err != nil {
		return err
	}
	if !exists {
		if err := sh("ip link add kv0 type veth peer name kv1 netns physical"); err != nil {
			return err
		}
	}
	err = sh("ip addr replace 10.98.0.2/30 dev kv0",
		"ip -n physical addr replace 10.98.0.1/30 dev kv1",
		"ip netns exec physical sysctl -w net.ipv4.ip_forward=1",
		"ip -n physical link set kv1 up", "ip link set kv0 up")
	if err != nil {
		return err
	}
	var routes strings.Builder
	routes.WriteString("route flush dev kv0 proto 98\n")
	for _, p := range direct {
		fmt.Fprintf(&routes, "route replace %s via 10.98.0.1 dev kv0 proto 98 metric 4294967295\n", p)
	}
	return run(routes.String(), "ip -batch -")
}

// inPhysical runs f on a thread in the physical netns; sockets it creates stay there.
func inPhysical[T any](f func() (T, error)) (v T, err error) {
	done := make(chan struct{})
	go func() {
		defer close(done)
		runtime.LockOSThread() // never unlocked: the thread dies with the goroutine
		var ns *os.File
		if ns, err = os.Open("/run/netns/physical"); err != nil {
			return
		}
		defer ns.Close()
		if err = unix.Setns(int(ns.Fd()), unix.CLONE_NEWNET); err != nil {
			return
		}
		v, err = f()
	}()
	<-done
	return v, err
}

func cake(dev string, mbit int) error {
	return sh(fmt.Sprintf("tc qdisc replace dev %s root cake bandwidth %dmbit overhead 54", dev, mbit))
}

// setupServer makes a kt device per client; its cake is set per session, from the client's rate.
func setupServer(cfg *ServerConfig, peers []peer) error {
	ifaces, err := net.Interfaces()
	if err != nil {
		return err
	}
	for _, ifc := range ifaces {
		if strings.HasPrefix(ifc.Name, "kt-") {
			if err := sh("ip link del " + ifc.Name); err != nil {
				return err
			}
		}
	}
	for _, p := range peers {
		err := sh("ip link add "+p.dev+" type kerntun",
			"sysctl -w net.ipv6.conf."+p.dev+".disable_ipv6=1",
			"ip addr add "+serverInner+"/32 peer "+p.address.String()+"/32 dev "+p.dev,
			"ip link set "+p.dev+" up")
		if err != nil {
			return err
		}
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
