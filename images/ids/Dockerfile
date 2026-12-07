# Suricata sensor. It runs inside a border router's network namespace (compose: network_mode service:<border>).
FROM alpine:3.20
RUN apk add --no-cache suricata
COPY cf-ids-start /usr/local/bin/cf-ids-start
ENTRYPOINT ["/usr/local/bin/cf-ids-start"]
