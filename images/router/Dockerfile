# FRR plus the tools the lab needs: nftables for policy, tcpdump/conntrack for debugging,
# ulogd to ship firewall drops to the collector.
FROM quay.io/frrouting/frr:10.2.1
RUN apk add --no-cache nftables tcpdump conntrack-tools iproute2-tc jq ulogd ulogd-json
COPY cf-start /usr/local/bin/cf-start
ENTRYPOINT ["/sbin/tini", "--", "/usr/local/bin/cf-start"]
