#!/bin/bash
# End-to-end test of the whole system in one VM:  test/vm.sh test/e2e.sh
# Build first:  make -C /lib/modules/$(uname -r)/build M=$PWD/kmod && CGO_ENABLED=0 go build -o kerntun .
#
#   init (client: kt0, kv0, daemon, tools) --- physical (wifi0 192.0.2.2, lan0 192.168.50.2) --- lan (192.168.50.10)
#                                                  | wifi0
#                                                 isp (8.8.8.8, 114.114.114.114, 223.5.5.5 targets) --- srv (203.0.113.1, VPS)
grep -q virtme /proc/cmdline || { echo "run through test/vm.sh: this loads a kernel module"; exit 2; }
cd "$(dirname "$0")/.." || exit 1
T=$(mktemp -d)
fails=0
trap '[ $fails = 0 ] || tail -n 30 "$T"/client-*.log "$T/server.log"' EXIT

ns() { ip netns exec "$@"; }
wait_for() { local n=$1; shift; for ((i = 0; i < n * 10; i++)); do eval "$*" && return 0; sleep 0.1; done; return 1; }
check() { if eval "$2" >/dev/null 2>&1; then echo "PASS $1"; else echo "FAIL $1"; fails=$((fails + 1)); fi; }
mbit() { iperf3 -c 8.8.8.8 -f m "$@" | awk '/receiver/ { print $7 }'; }
near_rate() { awk -v r="$1" 'BEGIN { exit !(r >= 75 && r <= 103) }'; }
from() { [ "$(ncat --recv-only -w3 "$1" 7)" = "$2" ]; }                           # the echo server at $1 sees us as $2
answer() { [ "$(dig +short +time=2 +tries=1 @10.99.0.2 "$1")" = "$2" ]; }          # the smart-mode resolver answers $1 with $2
decoy() { ns physical curl -sk "$@" https://203.0.113.1/ | grep -q "decoy site"; }
wifi3() { [ "$(ns physical timeout 5 tcpdump -ni wifi0 -c3 "$1" 2>/dev/null | wc -l)" = 3 ]; } # 3 packets on wifi0 match $1
same_as_srv() { # nmap finds the same ports from here as from srv
	local a=$(nmap -n -Pn "$@" 8.8.8.8 | grep -E '^[0-9]+/')
	[ -n "$a" ] && [ "$a" = "$(ns srv nmap -n -Pn "$@" 8.8.8.8 | grep -E '^[0-9]+/')" ]
}
start_client() {
	cat >"$T/client.toml" <<-EOF
		mode = "$1"
		server = "203.0.113.1"
		pin = "$pin"
		psk = "$psk"
		address = "10.99.0.2"
	EOF
	clog=$T/client-$1.log
	./kerntun client "$T/client.toml" >"$clog" 2>&1 &
	client=$!
	disown
	wait_for 20 'grep -q "connected over" "$clog"'
}

# ---- set up ------------------------------------------------------------------------------------
set -e
mkdir -p "$T/bin" /var/lib/kerntun "$T/site"
printf '#!/bin/sh\necho "$*" >>%s/resolvectl.log\n' "$T" >"$T/bin/resolvectl"
chmod +x "$T/bin/resolvectl"
export PATH=$T/bin:$PATH
modprobe udp_tunnel
insmod kmod/kerntun.ko

for n in physical lan isp srv; do
	ip netns add $n
	ns $n sysctl -qw net.ipv6.conf.all.disable_ipv6=1 net.ipv6.conf.default.disable_ipv6=1
	ip -n $n link set lo up
done
ip link add wifi0 netns physical type veth peer name phys netns isp
ip link add lan0 netns physical type veth peer name eth0 netns lan
ip link add wan netns srv type veth peer name to-srv netns isp
for a in physical,wifi0,192.0.2.2/24 physical,lan0,192.168.50.2/24 lan,eth0,192.168.50.10/24 \
	isp,phys,192.0.2.1/24 isp,to-srv,203.0.113.2/24 srv,wan,203.0.113.1/24; do
	IFS=, read -r n dev addr <<<"$a"
	ip -n $n addr add "$addr" dev "$dev"
	ip -n $n link set "$dev" up
done
ip -n physical route add default via 192.0.2.1
ip -n srv route add default via 203.0.113.2
ns isp sysctl -qw net.ipv4.ip_forward=1
for a in 8.8.8.8 114.114.114.114 223.5.5.5; do ip -n isp addr add $a/32 dev lo; done

cat >"$T/dns.py" <<-'PY'
	# Answers every A query with one fixed address: dns.py BIND ANSWER
	import socket, sys
	s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
	s.bind((sys.argv[1], 53))
	while True:
	    q, peer = s.recvfrom(512)
	    try:
	        i = 12
	        while q[i]:
	            i += q[i] + 1
	        q = q[:2] + b"\x81\x80\0\1\0\1\0\0\0\0" + q[12:i + 5] + b"\xc0\x0c\0\1\0\1\0\0\0\x3c\0\4" + socket.inet_aton(sys.argv[2])
	    except IndexError:
	        pass  # not a query (nmap's probe): echo it back
	    s.sendto(q, peer)
PY
ns isp iperf3 -s -D
ns isp ncat -lk 0.0.0.0 7 -c 'echo $NCAT_REMOTE_ADDR' &
ns lan ncat -lk 0.0.0.0 7 -c 'echo $NCAT_REMOTE_ADDR' &
ns isp python3 -I "$T/dns.py" 8.8.8.8 3.3.3.3 &
ns isp python3 -I "$T/dns.py" 223.5.5.5 1.1.1.1 &

openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes -days 2 -subj /CN=kerntun \
	-addext subjectAltName=IP:203.0.113.1 -keyout "$T/key.pem" -out "$T/cert.pem" 2>/dev/null
pin=$(openssl x509 -in "$T/cert.pem" -pubkey -noout | openssl pkey -pubin -outform DER | openssl dgst -sha256 -binary | base64)
psk=$(head -c32 /dev/urandom | base64)
echo '<html><body>decoy site</body></html>' >"$T/site/index.html"
cat >"$T/server.toml" <<-EOF
	cert = "$T/cert.pem"
	key = "$T/key.pem"
	site = "$T/site"
	wan = "wan"
	[[client]]
	name = "laptop"
	psk = "$psk"
	address = "10.99.0.2"
EOF
ns srv ./kerntun server "$T/server.toml" >"$T/server.log" 2>&1 &
wait_for 10 'ns srv ss -lun | grep -q :443'
ns srv python3 -I "$T/dns.py" 10.99.0.1 2.2.2.2 &
ns physical tcpdump -nUi wifi0 -w "$T/wifi.pcap" 2>/dev/null &
capture=$!
sleep 1
set +e

# ---- global mode ---------------------------------------------------------------------------------
start_client global
check "1. client is up over UDP" 'grep -q "connected over udp" "$clog"'
check "1. resolvectl pointed kt0 at the tunnel resolver" 'grep -qx "dns kt0 10.99.0.1" "$T/resolvectl.log"'
ns isp tcpdump -ni to-srv -c2 icmp -w "$T/icmp.pcap" 2>/dev/null &
sleep 0.5
check "1. ping 8.8.8.8" 'ping -c2 -W2 8.8.8.8'
sleep 1
check "1. target sees the server WAN address (icmp)" 'tcpdump -nr "$T/icmp.pcap" "src 203.0.113.1 and dst 8.8.8.8" | grep -q .'
check "1. target sees the server WAN address (tcp)" 'from 8.8.8.8 203.0.113.1'

down=$(mbit -t 8 -R)
up=$(mbit -t 8)
check "2. iperf3 download ${down} Mbit/s (want ~100)" 'near_rate $down'
check "2. iperf3 upload ${up} Mbit/s (want ~100)" 'near_rate $up'
check "3. nmap -sS open and closed port as from srv" 'same_as_srv -sS -p 7,9'
check "3. nmap -sU open and closed port as from srv" 'same_as_srv -sU -p 53,54'
check "5. LAN host reachable, sees physical's LAN address" 'from 192.168.50.10 192.168.50.2'

# Traffic of every kind, so the leak check below has something to find.
{
	ping -c1 -W1 1.1.1.1
	echo x | ncat -u -w1 9.9.9.9 5353
	curl -s -m2 http://1.2.3.4/
	dig +time=1 +tries=1 @9.9.9.9 example.org
	nmap -n -Pn -sS -p 80,443 9.9.9.9
} >/dev/null 2>&1

# ---- UDP blocked: switch to TCP, then back ------------------------------------------------------
ping -i 0.2 -q 8.8.8.8 >/dev/null &
pinger=$!
ns isp nft add table inet block
ns isp nft add chain inet block f '{ type filter hook forward priority 0; }'
ns isp nft add rule inet block f ip daddr 203.0.113.1 udp dport 443 drop
t0=$(date +%s.%N)
wait_for 30 'grep -q "switching to tcp" "$clog"'
switch=$(awk -v a="$t0" -v b="$(date +%s.%N)" 'BEGIN { printf "%.1f", b - a }')
check "6. client switched to TCP in ${switch}s (want <=10)" 'awk -v s=$switch "BEGIN { exit !(s <= 10) }"'
check "6. ping over TCP" 'ping -c3 -W2 8.8.8.8'
tcp=$(mbit -t 5)
check "6. iperf3 over TCP ${tcp} Mbit/s (want ~100)" 'near_rate $tcp'
check "6. TLS 17 03 03 records on TCP/443" 'wifi3 "tcp port 443 and tcp[((tcp[12]&0xf0)>>2):2]=0x1703 and tcp[((tcp[12]&0xf0)>>2)+2]=0x03"'
ns isp nft delete table inet block
check "6. UDP trial brings UDP back" 'wait_for 100 "grep -q \"udp trial succeeded\" \"\$clog\""'
check "6. ping over UDP again" 'ping -c3 -W2 8.8.8.8'
check "6. UDP/443 carries the data again" 'wifi3 "udp port 443"'
kill $pinger

# ---- fail closed ---------------------------------------------------------------------------------
kill -9 $client
ip link del kt0
check "8. kt0 gone: unreachable" 'ping -c1 -W1 8.8.8.8 2>&1 | grep -qi unreachable'
ip link add kt0 type kerntun
ip addr add 10.99.0.2 peer 10.99.0.1 dev kt0
ip link set kt0 up
ip route add default dev kt0
check "8. kt0 without session: unreachable" 'ping -c1 -W1 8.8.8.8 2>&1 | grep -qi unreachable'
ip link del kt0
sleep 1
kill $capture
sleep 1
n=$(tcpdump -nr "$T/wifi.pcap" 2>/dev/null | wc -l)
# What is left on the Wi-Fi veth once ARP and the tunnel's outer 5-tuple are removed:
leaked=$(tcpdump -nr "$T/wifi.pcap" 'not arp and not (host 192.0.2.2 and host 203.0.113.1 and (tcp or udp) and port 443)' 2>/dev/null | wc -l)
check "4. zero leak on the Wi-Fi veth ($n packets, all outer 5-tuple or ARP)" '[ $n -gt 100 ] && [ $leaked = 0 ]'

# ---- decoy ---------------------------------------------------------------------------------------
check "7. https decoy" 'decoy'
check "7. http3 decoy" 'decoy --http3-only'
check "7. http redirects with 301" 'ns physical curl -si http://203.0.113.1/ | head -1 | grep -q 301'

# ---- smart mode ----------------------------------------------------------------------------------
printf '114.114.114.114/32\n223.5.5.5/32\n' >/var/lib/kerntun/china.txt
printf '#server=/off.test/114.114.114.114 # disabled upstream entry\nserver=/cn.test/114.114.114.114\n' >/var/lib/kerntun/accelerated-domains.china.conf
start_client smart
check "9. smart client is up" 'grep -q "connected over" "$clog"'
check "9. CN target reached directly (source = physical's address)" 'from 114.114.114.114 192.0.2.2'
check "9. foreign target still through the tunnel" 'from 8.8.8.8 203.0.113.1'
check "9. listed domain answered by the CN resolver" 'answer a.cn.test 1.1.1.1'
check "9. other domain answered through the tunnel" 'answer a.example.org 2.2.2.2'

# ---- teardown: the server's QUIC socket must survive losing its kernel hook, and the module must unload
kill $client
ip link del kt0
ip -n srv link del kt-laptop
check "10. HTTP/3 still served after the kernel hook is gone" 'decoy --http3-only'
check "10. rmmod kerntun" 'rmmod kerntun'
check "10. no kernel warnings" '! dmesg | grep -E "WARNING|BUG:|Oops|RIP:"'

echo
[ $fails = 0 ] && echo "all checks passed" || echo "$fails checks FAILED"
exit $((fails > 0))
