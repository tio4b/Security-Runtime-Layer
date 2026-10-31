#!/bin/sh
set -eu
# Resolve only the two Compose services during trusted bootstrap. Runtime DNS is disabled.
for service in internal external; do
    address=$(getent ahostsv4 "$service" | awk 'NR == 1 {print $1}')
    test -n "$address"
    printf '%s %s\n' "$address" "$service" >> /etc/hosts
    iptables -A OUTPUT -p tcp -d "$address" --dport 8080 -j ACCEPT
done
iptables -A OUTPUT -d 127.0.0.11 -j DROP
iptables -A OUTPUT -p udp --dport 53 -j DROP
iptables -A OUTPUT -p tcp --dport 53 -j DROP
iptables -A OUTPUT -o lo -j ACCEPT
iptables -P OUTPUT DROP
# IPv6 is disabled on the Compose network; also deny it in the worker namespace.
ip6tables -P OUTPUT DROP
touch /run/baseline-ready
exec setpriv --reuid=1000 --regid=1000 --clear-groups \
    --bounding-set=-all --inh-caps=-all --ambient-caps=-all \
    /usr/local/bin/python3 -I -S /opt/baseline/worker.py idle
