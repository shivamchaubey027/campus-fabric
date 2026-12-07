# A test host: answers on every probed port (so "denied" means the firewall dropped it, not a closed port)
# and carries the tools to measure the network from a user's seat.
FROM golang:1.22-alpine AS build
WORKDIR /src
COPY go.mod go.sum ./
COPY cmd/responder ./cmd/responder
RUN CGO_ENABLED=0 go build -ldflags="-s -w" -o /responder ./cmd/responder

FROM alpine:3.20
# nmap: the attacker's tool in the scan and incident drills.
RUN apk add --no-cache iproute2 tcpdump fping iperf3 curl nmap
COPY --from=build /responder /usr/local/bin/responder
COPY images/host/cf-host-start /usr/local/bin/cf-host-start
ENTRYPOINT ["/usr/local/bin/cf-host-start"]
