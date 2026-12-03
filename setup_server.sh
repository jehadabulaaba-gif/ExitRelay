#!/bin/bash
# One-time VPS setup (Linux, run as root): IP forwarding + NAT for the relay's TUN subnet.
set -e
SUBNET=${SUBNET:-10.8.0.0/24}
IFACE=$(ip route show default | awk '{print $5; exit}')
sysctl -w net.ipv4.ip_forward=1
echo "net.ipv4.ip_forward=1" > /etc/sysctl.d/99-exitrelay.conf
iptables -t nat -C POSTROUTING -s "$SUBNET" -o "$IFACE" -j MASQUERADE 2>/dev/null || \
  iptables -t nat -A POSTROUTING -s "$SUBNET" -o "$IFACE" -j MASQUERADE
iptables -C FORWARD -i xl0 -j ACCEPT 2>/dev/null || iptables -A FORWARD -i xl0 -j ACCEPT
iptables -C FORWARD -o xl0 -m state --state RELATED,ESTABLISHED -j ACCEPT 2>/dev/null || \
  iptables -A FORWARD -o xl0 -m state --state RELATED,ESTABLISHED -j ACCEPT
iptables -t mangle -C FORWARD -p tcp --tcp-flags SYN,RST SYN -j TCPMSS --clamp-mss-to-pmtu 2>/dev/null || \
  iptables -t mangle -A FORWARD -p tcp --tcp-flags SYN,RST SYN -j TCPMSS --clamp-mss-to-pmtu
echo "Done. Start with: RELAY_KEY='<16+ chars>' python3 -m exitrelay.server --port 4000"
echo "Remember to open UDP 4000 in your VPS firewall."
