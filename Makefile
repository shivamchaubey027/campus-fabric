# Everyday lab commands. Run from the repo root.
.PHONY: images compile up reload down probe failover test contain scan ids-check alerts

images: ## build the router, test-host, collector and IDS images (first time, or after a Dockerfile change)
	docker build -t campus-router:latest images/router
	docker build -t campus-host:latest -f images/host/Dockerfile .
	docker build -t campus-collector:latest -f images/collector/Dockerfile .
	docker build -t campus-ids:latest images/ids

compile: ## intent/campus.yaml -> lab/
	go run ./cmd/fabricctl compile

up: compile ## start (or update) the lab
	cd lab && docker compose up -d

reload: compile ## recompile, then restart every router so it loads its new frr.conf / nftables.nft
	docker restart $$(docker ps --filter label=campus.role --format '{{.Names}} {{.Label "campus.role"}}' | awk '$$2 != "host" && $$2 != "ids" && $$2 != "collector" {print $$1}') > /dev/null
	@# an IDS shares its border's network namespace; a restarted border has a new one, so restart the sensor too
	@ids=$$(docker ps -a --filter label=campus.role=ids --format '{{.Names}}'); [ -z "$$ids" ] || docker restart $$ids > /dev/null
	@echo "routers restarted; give OSPF/BGP ~45 s before measuring"

contain: compile ## apply firewall changes (e.g. quarantine) to every router in place: no restart, routing untouched
	scenarios/apply-firewall.sh

down: ## stop the lab and remove its containers and networks
	cd lab && docker compose down

probe: ## prove the policy with real packets (every host x host x port)
	mkdir -p results
	@# the prober is an authorised scanner: open a maintenance window so its denies do not page anyone
	@[ ! -d lab/logs ] || echo "$$(( $$(date +%s) + 120 )) maintenance window: make probe" > lab/logs/maintenance
	go run ./cmd/fabricctl probe -json results/probe-$$(date +%Y%m%d-%H%M%S).jsonl; rc=$$?; \
	  [ ! -d lab/logs ] || echo "0 closed" > lab/logs/maintenance; exit $$rc

failover: ## kill the core carrying a live stream, 3 runs, measure the outage
	scenarios/core-failover.sh

scan: ## internal port scans from 3 hosts; each must raise one alert; measures detection time
	scenarios/scan.sh

ids-check: ## traffic the edge IDS must flag (attack tool, C2 DNS lookup, outbound SMB, SYN sweep)
	scenarios/ids-check.sh

alerts: ## follow the collector's alerts
	docker logs -f cf-collector

test: ## unit tests
	go test ./...
