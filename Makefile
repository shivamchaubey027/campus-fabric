# Everyday lab commands. Run from the repo root.
.PHONY: images compile up reload down probe failover test

images: ## build the router and test-host images (first time, or after a Dockerfile change)
	docker build -t campus-router:latest images/router
	docker build -t campus-host:latest -f images/host/Dockerfile .

compile: ## intent/campus.yaml -> lab/
	go run ./cmd/fabricctl compile

up: compile ## start (or update) the lab
	cd lab && docker compose up -d

reload: compile ## recompile, then restart every router so it loads its new frr.conf / nftables.nft
	docker restart $$(docker ps --filter label=campus.role --format '{{.Names}} {{.Label "campus.role"}}' | awk '$$2 != "host" {print $$1}') > /dev/null
	@echo "routers restarted; give OSPF/BGP ~45 s before measuring"

down: ## stop the lab and remove its containers and networks
	cd lab && docker compose down

probe: ## prove the policy with real packets (every host x host x port)
	mkdir -p results
	go run ./cmd/fabricctl probe -json results/probe-$$(date +%Y%m%d-%H%M%S).jsonl

failover: ## kill the core carrying a live stream, 3 runs, measure the outage
	scenarios/core-failover.sh

test: ## unit tests
	go test ./...
