#!/bin/bash
# End-to-end test of the whole system in one VM:  test/vm.sh test/e2e.sh
# Build first:  make -C /lib/modules/$(uname -r)/build M=$PWD/kmod && CGO_ENABLED=0 go build -o kerntun .
#
#   init (client: kt0, kv0, daemon, tools) --- physical (wifi0 192.0.2.2, lan0 192.168.50.2) --- lan (192.168.50.10)
#                                                  | wifi0
#                                                 isp (8.8.8.8, 114.114.114.114, 223.5.5.5 targets) --- srv (203.0.113.1, VPS)
#                                                  | phys2
#   c2 (a second client, global mode) --- c2phys (wifi1 198.51.100.2)
grep -q virtme /proc/cmdline || { echo "run through test/vm.sh: this loads a kernel module"; exit 2; }
cd "$(dirname "$0")/.." || exit 1
T=$(mktemp -d)
fails=0
trap '[ $fails = 0 ] || tail -n 30 "$T"/client-*.log "$T/server.log"' EXIT

ns() { ip netns exec "$@"; }
wait_for() { local n=$1; shift; for ((i = 0; i < n * 10; i++)); do eval "$*" && return 0; sleep 0.1; done; return 1; }
check() { if eval "$2" >/dev/null 2>&1; then echo "PASS $1"; else echo "FAIL $1"; fails=$((fails + 1)); fi; }
mbit() { iperf3 -c 8.8.8.8 -f m "$@" | awk '/receiver/ { print $7 }'; }
near() { awk -v r="$1" -v t="$2" 'BEGIN { exit !(r >= .75 * t && r <= 1.03 * t) }'; } # rate $1 is about $2
from() { [ "$(ncat --recv-only -w3 "$1" 7)" = "$2" ]; }                           # the echo server at $1 sees us as $2
answer() { [ "$(dig +short +time=2 +tries=1 @10.99.0.2 "$1")" = "$2" ]; }          # the smart-mode resolver answers $1 with $2
decoy() { ns physical timeout 8 curl -sk "$@" https://203.0.113.1/ | grep -q "decoy site"; }
wifi3() { [ "$(ns physical timeout 5 tcpdump -ni wifi0 -c3 "$1" 2>/dev/null | wc -l)" = 3 ]; } # 3 packets on wifi0 match $1
no_packets() { local packets; packets=$(tcpdump -nr "$1" "$2") && [ -z "$packets" ]; }
same_as_srv() { # nmap finds the same ports from here as from srv
	local a=$(nmap -n -Pn "$@" 8.8.8.8 | grep -E '^[0-9]+/')
	[ -n "$a" ] && [ "$a" = "$(ns srv nmap -n -Pn "$@" 8.8.8.8 | grep -E '^[0-9]+/')" ]
}
start_client() {
	echo "$1" >/var/lib/kerntun/mode
	cat >"$T/client.toml" <<-EOF
		server = "203.0.113.1"
		sni = "203.0.113.1.nip.io"
		pin = "$pin"
		psk = "$psk"
		address = "10.99.0.2"
		down = 200
		up = 50
		cn_dns = "${2:-223.5.5.5}"
		dns = "${2:-10.99.0.1}"
	EOF
	clog=$T/client-$1.log
	./kerntun client "$T/client.toml" >"$clog" 2>&1 &
	client=$!
	disown
}

# ---- set up ------------------------------------------------------------------------------------
set -e
mkdir -p "$T/bin" /var/lib/kerntun "$T/site"
mount -t tmpfs tmpfs /var/lib/kerntun
export T
cat >"$T/bin/resolvectl" <<'EOF'
#!/bin/sh
echo "$*" >>"$T/resolvectl.log"
if [ "$1" = dns ] && [ -e "$T/pause" ]; then
	touch "$T/paused"
	while [ -e "$T/pause" ]; do sleep .05; done
fi
EOF
chmod +x "$T/bin/resolvectl"
export PATH=$T/bin:$PATH
modprobe udp_tunnel
insmod kmod/kerntun.ko

for n in physical lan isp srv c2 c2phys; do
	ip netns add $n
	ns $n sysctl -qw net.ipv6.conf.all.disable_ipv6=1 net.ipv6.conf.default.disable_ipv6=1
	ip -n $n link set lo up
done
ip link add wifi0 netns physical type veth peer name phys netns isp
ip link add lan0 netns physical type veth peer name eth0 netns lan
ip link add wan netns srv type veth peer name to-srv netns isp
ip link add wifi1 netns c2phys type veth peer name phys2 netns isp
for a in physical,wifi0,192.0.2.2/24 physical,lan0,192.168.50.2/24 lan,eth0,192.168.50.10/24 \
	isp,phys,192.0.2.1/24 isp,to-srv,203.0.113.2/24 srv,wan,203.0.113.1/24 c2phys,wifi1,198.51.100.2/24 isp,phys2,198.51.100.1/24; do
	IFS=, read -r n dev addr <<<"$a"
	ip -n $n addr add "$addr" dev "$dev"
	ip -n $n link set "$dev" up
done
ip -n physical route add default via 192.0.2.1
ns physical sysctl -qw net.ipv6.conf.lan0.disable_ipv6=0
ns lan sysctl -qw net.ipv6.conf.eth0.disable_ipv6=0
ip -n physical -6 addr add 2001:db8:50::2/64 dev lan0 nodad
ip -n lan -6 addr add 2001:db8:50::10/64 dev eth0 nodad
ip -n c2phys route add default via 198.51.100.1
ip -n srv route add default via 203.0.113.2
ns isp sysctl -qw net.ipv4.ip_forward=1
for a in 8.8.8.8 114.114.114.114 223.5.5.5; do ip -n isp addr add $a/32 dev lo; done

# A second, unmanaged exit with more specific routes than the default.
ip link add extra type veth peer name extra1 netns lan
ip link set extra up
ip -n lan link set extra1 up
ns lan sysctl -qw net.ipv6.conf.extra1.disable_ipv6=0
ip addr add 192.0.2.33/30 dev extra
ip -n lan addr add 192.0.2.34/30 dev extra1
ip -6 addr add 2001:db8:10::1/64 dev extra nodad
ip -n lan -6 addr add 2001:db8:10::2/64 dev extra1 nodad
ping -qc1 -W1 192.0.2.34 >/dev/null
ping -qc1 -W1 2001:db8:10::2 >/dev/null
./kerntun guard

cat >"$T/dns.py" <<-'PY'
	# Answer with an address, or with the sender's IPv4 address when ANSWER is "source".
	import socket, sys
	s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
	s.bind((sys.argv[1], 53))
	while True:
	    q, peer = s.recvfrom(512)
	    try:
	        i = 12
	        while q[i]:
	            i += q[i] + 1
	        answer = peer[0] if sys.argv[2] == "source" else sys.argv[2]
	        q = q[:2] + b"\x81\x80\0\1\0\1\0\0\0\0" + q[12:i + 5] + b"\xc0\x0c\0\1\0\1\0\0\0\x3c\0\4" + socket.inet_aton(answer)
	    except IndexError:
	        pass  # not a query (nmap's probe): echo it back
	    s.sendto(q, peer)
PY
ns isp iperf3 -s -D
ns isp ncat -lk 0.0.0.0 7 -c 'echo $NCAT_REMOTE_ADDR' &
ns lan ncat -lk 0.0.0.0 7 -c 'echo $NCAT_REMOTE_ADDR' &
ns lan ncat -lu 192.168.50.10 17001 >/dev/null &
ns isp python3 -I "$T/dns.py" 8.8.8.8 3.3.3.3 &
ns isp python3 -I "$T/dns.py" 223.5.5.5 source &

openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes -days 2 -subj /CN=kerntun \
	-addext subjectAltName=IP:203.0.113.1 -keyout "$T/key.pem" -out "$T/cert.pem" 2>/dev/null
pin=$(openssl x509 -in "$T/cert.pem" -pubkey -noout | openssl pkey -pubin -outform DER | openssl dgst -sha256 -binary | base64)
psk=$(head -c32 /dev/urandom | base64)
psk2=$(head -c32 /dev/urandom | base64)
echo '<html><body>decoy site</body></html>' >"$T/site/index.html"
cat >"$T/server.toml" <<-EOF
	cert = "$T/cert.pem"
	key = "$T/key.pem"
	site = "$T/site"
	wan = "wan"
	bandwidth = 100
EOF
mkdir "$T/clients"
printf 'name = "laptop"\npsk = "%s"\n' "$psk" >"$T/clients/10.99.0.2.toml"
printf 'name = "second"\npsk = "%s"\n' "$psk2" >"$T/clients/10.99.0.3.toml"
ns srv ./kerntun server "$T/server.toml" >"$T/server.log" 2>&1 &
wait_for 10 'ns srv ss -lun | grep -q :443'
ns srv python3 -I "$T/dns.py" 10.99.0.1 2.2.2.2 &
ns physical tcpdump -nUi wifi0 -w "$T/wifi.pcap" 2>/dev/null &
capture=$!
ns lan tcpdump -nUi eth0 -w "$T/lan.pcap" 2>/dev/null &
lan_capture=$!
sleep 1
ns physical ping -6 -c1 -W2 2001:db8:50::10 >/dev/null
set +e

# ---- global mode ---------------------------------------------------------------------------------
real_psk=$psk
psk=$(head -c32 /dev/urandom | base64)
start_client global
check "0. a wrong PSK cannot promote the UDP or TCP session" \
  'wait_for 10 "grep -q \"connect tcp: server did not accept tunnel session\" \"\$clog\"" && grep -q "connect udp: server did not accept tunnel session" "$clog" && ! grep -q "connected over" "$clog"'
kill "$client"
wait "$client" 2>/dev/null
psk=$real_psk
start_client global
check "1. client is up over UDP" 'wait_for 20 "grep -q \"connected over udp\" \"\$clog\""'
check "1. resolvectl pointed kt0 at the tunnel resolver" 'grep -qx "dns kt0 10.99.0.1" "$T/resolvectl.log"'
ns isp tcpdump -ni to-srv -c2 icmp -w "$T/icmp.pcap" 2>/dev/null &
sleep 0.5
tx_before=$(< /sys/class/net/kt0/statistics/tx_bytes)
check "1. ping 8.8.8.8" 'ping -c2 -s56 -W2 8.8.8.8'
check "1. UDP TX counts only the two inner IPv4 packets" \
	'(( $(< /sys/class/net/kt0/statistics/tx_bytes) - tx_before == 2 * (20 + 8 + 56) ))'
sleep 1
check "1. target sees the server WAN address (icmp)" 'tcpdump -nr "$T/icmp.pcap" "src 203.0.113.1 and dst 8.8.8.8" | grep -q .'
check "1. target sees the server WAN address (tcp)" 'from 8.8.8.8 203.0.113.1'
check "1. global DNS works without smart-mode lists" '[ "$(dig +short +time=2 +tries=1 @10.99.0.1 a.cn.test)" = 2.2.2.2 ]'
check "1. additional IPv4 and IPv6 routes cannot bypass kt0" '! ping -qc1 -W1 192.0.2.34 && ! ping -qc1 -W1 2001:db8:10::2'

# The QUIC connection idles out at 30s; the kernel heartbeats must keep the
# session alive on both sides well past the 90s liveness timeout.
sleep 100
check "1b. session alive after 100s idle (QUIC connection long gone)" 'from 8.8.8.8 203.0.113.1'
check "1b. server never deleted the session" '! dmesg | grep -q "kt-2: session .* dead"'
# quic-go has to answer the server's last QUIC packets until its connection idles out; closed
# early, it leaves the server retransmitting into a socket nobody reads.
check "1b. no unread datagrams on the outer socket" \
	'! ns physical ss -uan | awk "NR > 1 && \$2 != 0 { f = 1 } END { exit !f }"'

down=$(mbit -t 8 -R)
up=$(mbit -t 8)
check "2. iperf3 download ${down} Mbit/s (want ~100: the server's bandwidth, below the client's 200)" 'near $down 100'
check "2. iperf3 upload ${up} Mbit/s (want ~50: the client's up)" 'near $up 50'
check "3. nmap -sS open and closed port as from srv" 'same_as_srv -sS -p 7,9'
check "3. nmap -sU open and closed port as from srv" 'same_as_srv -sU -p 53,54'
check "5. LAN echo is unreachable" '! ncat --recv-only -w2 192.168.50.10 7'
check "5. dual-stack LAN is not a client IPv6 exit" '! ping -6 -p a1b2c3d4 -c1 -W1 2001:db8:50::10'
# A normal UDP socket to the VPS has the same address and port as the tunnel.
printf 'KT-PROBE' >/dev/udp/203.0.113.1/443
# Only replies may enter a tunnel device: a datagram opened from the server's WAN side to the
# client's inner address is dropped there.
ip -n isp route add 10.99.0.2/32 via 203.0.113.1
timeout 3 tcpdump -ni kt0 -c1 'udp dst port 9 and src host 203.0.113.2' >/dev/null 2>&1 &
wan_in=$!
sleep 1
echo x | ns isp ncat -u -w1 10.99.0.2 9
check "5. a datagram opened from the WAN side into the tunnel is dropped" 'wait $wan_in; [ $? = 124 ]'

# ---- a second client at the same time, in its own pair of netns ---------------------------------
cat >"$T/c2.toml" <<-EOF
	server = "203.0.113.1"
	sni = "203.0.113.1.nip.io"
	pin = "$pin"
	psk = "$psk2"
	address = "10.99.0.3"
	down = 100
	up = 100
	cn_dns = "223.5.5.5"
	dns = "10.99.0.1"
EOF
ns c2 sh -c "mount --bind /run/netns/c2phys /run/netns/physical && exec ./kerntun client $T/c2.toml" >"$T/client-2.log" 2>&1 &
client2=$!
check "11. second client is up" 'wait_for 20 "grep -q \"connected over\" \"\$T/client-2.log\""'
check "11. second client's traffic leaves from the server" '[ "$(ns c2 ncat --recv-only -w3 8.8.8.8 7)" = 203.0.113.1 ]'
check "11. first client still works" 'from 8.8.8.8 203.0.113.1'
ns isp nft 'add table inet loss; add chain inet loss f { type filter hook forward priority 0; }; add rule inet loss f iifname "phys2" udp dport 443 numgen inc mod 3 0 drop'
ns c2 ping -qi .008 8.8.8.8 >/dev/null &
traffic=$!
check "11. one-way upstream loss switches the second client to TCP" 'wait_for 12 "grep -q \"switching to tcp\" \"\$T/client-2.log\"" && ns c2 ping -qc2 -W1 8.8.8.8'
kill $traffic
ns isp nft delete table inet loss
kill $client2
ip -n c2 link del kt0

# Traffic of every kind, so the leak check below has something to find.
{
	ping -c1 -W1 1.1.1.1
	echo x | ncat -u -w1 9.9.9.9 5353
	curl -s -m2 http://1.2.3.4/
	dig +time=1 +tries=1 @9.9.9.9 example.org
	nmap -n -Pn -sS -p 80,443 9.9.9.9
} >/dev/null 2>&1

# ---- UDP blocked: switch to TCP, then back ------------------------------------------------------
# Fewer than ten packets per health window, as with occasional DNS queries.
ping -i 1 -q 8.8.8.8 >/dev/null &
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
check "6. iperf3 upload over TCP ${tcp} Mbit/s (want ~50)" 'near $tcp 50'
ns physical timeout 15 tcpdump -ni wifi0 -c3 'tcp port 443 and tcp[((tcp[12]&0xf0)>>2)]=0x17 and tcp[((tcp[12]&0xf0)>>2)+3]>=0x20' -w "$T/bigrec.pcap" 2>/dev/null &
bigrec=$!
tcp=$(mbit -t 5 -R)
check "6. iperf3 download over TCP ${tcp} Mbit/s (want ~100)" 'near $tcp 100'
check "6. coalesced TLS records (length >= 8KB) on the wire" 'wait $bigrec'
check "6. TLS 17 03 03 records on TCP/443" 'wifi3 "tcp port 443 and tcp[((tcp[12]&0xf0)>>2):2]=0x1703 and tcp[((tcp[12]&0xf0)>>2)+2]=0x03"'

# Stall the outer TCP socket during a transfer. A short write
# must resume at the exact byte offset, without replacing the session.
head -c 12M /dev/urandom >"$T/sent"
ns isp timeout 15 ncat -l --recv-only 8.8.8.8 7001 >"$T/received" &
sink=$!
wait_for 3 'ns isp ss -Hlt "sport = :7001" | grep -q .'
timeout 15 ncat --send-only 8.8.8.8 7001 <"$T/sent" &
sender=$!
wait_for 3 'test -s "$T/received"'
ns isp nft 'add table inet stall; add chain inet stall f { type filter hook forward priority 0; }; add rule inet stall f tcp dport 443 counter drop'
sleep 1
check "6. TCP transfer hit the simulated stall" 'ns isp nft list table inet stall | grep -Eq "counter packets [1-9]"'
ns isp nft delete table inet stall
check "6. stalled TCP resumes byte-for-byte on the same session" \
  'wait "$sender" && wait "$sink" && cmp "$T/sent" "$T/received" && [ "$(grep -c "laptop: tcp session" "$T/server.log")" = 1 ]'

check "6. server reaps the starved UDP session after 90s" 'wait_for 120 "dmesg | grep -q \"kt-2: session .* dead: -ETIMEDOUT\""'
ns isp nft flush chain inet block f
# A trial that fires while UDP is still blocked backs off 2 minutes first.
check "6. UDP trial brings UDP back" 'wait_for 180 "grep -q \"udp trial succeeded\" \"\$clog\""'
check "6. ping over UDP again" 'ping -c3 -W2 8.8.8.8'
check "6. UDP/443 carries the data again" 'wifi3 "udp port 443"'

# Only full-size UDP packets fail after the trial has released the old TCP session.
trials=$(grep -c 'udp trial$' "$clog")
ip -n isp link set to-srv mtu 1334
check "6. full-size inner packet fits at PMTU 1334" 'ping -q -M do -s 1252 -c2 -W1 8.8.8.8'
ip -n isp link set to-srv mtu 1333
check "6. PMTU 1333: fall back to TCP and recover full-size traffic" 'wait_for 12 "[ \"\$(grep -c \"switching to tcp\" \"\$clog\")\" -ge 2 ]" && ping -q -M do -s 1252 -c2 -W1 8.8.8.8'
ip -n isp link set to-srv mtu 1500
ip -n physical route flush cache
ns isp nft delete table inet block
download=$(mbit -R -b 1M -t 70)
check "6. TCP download survives the old one-minute retry" 'near "$download" 1 && [ "$(grep -c "udp trial$" "$clog")" = "$trials" ]'
kill $pinger

# ---- fail closed ---------------------------------------------------------------------------------
kill -9 $client
ip link del kt0
check "8. guard survives daemon and device removal" '! ping -qc1 -W1 192.0.2.34 && ! ping -qc1 -W1 2001:db8:10::2'
check "8. kt0 gone: unreachable" 'ping -c1 -W1 8.8.8.8 2>&1 | grep -qi unreachable'
ip link add kt0 type kerntun
ip addr add 10.99.0.2 peer 10.99.0.1 dev kt0
ip link set kt0 up
ip route add default dev kt0
check "8. kt0 without session: unreachable" 'ping -c1 -W1 8.8.8.8 2>&1 | grep -qi unreachable'
ip link del kt0
sleep 1
kill $capture
kill $lan_capture
wait $capture
wait $lan_capture
n=$(tcpdump -nr "$T/wifi.pcap" 2>/dev/null | wc -l)
# The PMTU test also generates inbound ICMP fragmentation-needed messages.
unexpected=$(tcpdump -nnr "$T/wifi.pcap" -c5 'not arp and not (host 192.0.2.2 and host 203.0.113.1 and (tcp or udp) and port 443)
  and not (src host 192.0.2.1 and dst host 192.0.2.2 and icmp[0:2] = 0x0304 and icmp[6:2] = 1333)') || exit 1
check "4. no application traffic outside the tunnel on Wi-Fi ($n packets)" '[ $n -gt 100 ] && [ -z "$unexpected" ]'
[ -z "$unexpected" ] || printf '%s\n' "$unexpected"
check "4. ordinary UDP to the VPN endpoint was not sent directly" \
  'no_packets "$T/wifi.pcap" "udp dst port 443 and udp[4:2] = 16 and udp[8:4] = 0x4b542d50"'
check "4. working LAN link observed the underlay IPv6 control ping" 'tcpdump -nr "$T/lan.pcap" "icmp6[0] = 128" | grep -q .'
check "4. no client TCP or marked IPv6 echo requests reached the LAN" \
  'no_packets "$T/lan.pcap" "tcp dst port 7 or (icmp6[0] = 128 and ip6[64:4] = 0xa1b2c3d4)"'

# ---- decoy ---------------------------------------------------------------------------------------
check "7. https decoy" 'decoy'
check "7. http3 decoy" 'decoy --http3-only'
check "7. http redirects with 301" 'ns physical curl -si http://203.0.113.1/ | head -1 | grep -q 301'

# ---- smart mode by a reload while the client cannot reach the server, back to global by another --
ns isp nft add table inet block
ns isp nft add chain inet block f '{ type filter hook forward priority 0; }'
ns isp nft add rule inet block f ip daddr 203.0.113.1 drop
start_client global 223.5.5.5
wait_for 10 'grep -q "connect udp" "$clog"'
printf '114.114.114.114/32\n223.5.5.5/32\n' >/var/lib/kerntun/china.txt
printf 'server=/cn.test/114.114.114.114\n' >/var/lib/kerntun/accelerated-domains.china.conf
echo smart >/var/lib/kerntun/mode
kill -HUP $client
check "9. a reload applies while connecting: CN target direct (source = physical's address)" 'wait_for 5 "from 114.114.114.114 192.0.2.2"'
ns isp nft delete table inet block
check "9. smart client connects once the server is reachable" 'wait_for 20 "grep -q \"connected over\" \"\$clog\""'
check "9. resolvectl pointed kt0 at the smart-mode resolver" 'grep -qx "dns kt0 10.99.0.2" "$T/resolvectl.log"'
check "9. foreign target through the tunnel" 'from 8.8.8.8 203.0.113.1'
check "9. listed domain reaches the shared DNS address directly" 'answer a.cn.test 192.0.2.2'
check "9. other domain reaches the same DNS address through the tunnel" 'answer a.example.org 203.0.113.1'
check "9. LAN host in smart mode sees the physical address" 'from 192.168.50.10 192.168.50.2'
exec 8>/dev/udp/192.168.50.10/17001
ns lan timeout 3 tcpdump -ni eth0 -c1 'udp dst port 17001' >/dev/null 2>&1 &
sniff=$!
sleep .3
printf before >&8
check "9. connected UDP socket reaches LAN before switch" 'wait $sniff'
tc qdisc change dev kt0 root cake bandwidth 41mbit
touch "$T/pause"
echo global >/var/lib/kerntun/mode
kill -HUP $client
check "9. smart DNS stops before resolver reconfiguration" 'wait_for 5 "test -e \"\$T/paused\"" && [ -z "$(ss -Hlnut "src 10.99.0.2:53")" ]'
rm "$T/pause"
check "9. a reload back to global keeps the session: CN target through the tunnel" 'wait_for 5 "from 114.114.114.114 203.0.113.1" && [ $(grep -c "connected over" "$clog") = 1 ]'
ns lan timeout 3 tcpdump -ni eth0 -c1 'udp dst port 17001' >/dev/null 2>&1 &
sniff=$!
sleep .3
printf after >&8 2>/dev/null
exec 8>&-
check "9. pre-existing smart socket cannot keep its LAN bypass" 'wait $sniff; [ $? = 124 ]'
check "9. reload leaves the live shaper untouched" 'tc qdisc show dev kt0 | grep -q "bandwidth 41Mbit"'

# ---- teardown: the server's QUIC socket must survive losing its kernel hook, and the module must unload
kill $client
ip link del kt0
ip -n srv link del kt-2
ip -n srv link del kt-3
check "10. HTTP/3 still served after the kernel hook is gone" 'decoy --http3-only'
check "10. rmmod kerntun" 'rmmod kerntun'
check "10. no kernel warnings" '! dmesg | grep -E "WARNING|BUG:|Oops|RIP:"'

echo
[ $fails = 0 ] && echo "all checks passed" || echo "$fails checks FAILED"
exit $((fails > 0))
