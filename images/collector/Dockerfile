# The lab's collector (small SIEM): firewall drops over UDP + IDS eve.json -> events, rules, alerts.
FROM golang:1.22-alpine AS build
WORKDIR /src
COPY go.mod go.sum ./
COPY internal/detect ./internal/detect
COPY cmd/collector ./cmd/collector
RUN CGO_ENABLED=0 go build -ldflags="-s -w" -o /collector ./cmd/collector

FROM alpine:3.20
COPY --from=build /collector /usr/local/bin/collector
ENTRYPOINT ["/usr/local/bin/collector"]
