.PHONY: verify loop arch test build run demo docker

verify:
	bash scripts/verify.sh

loop:
	bash scripts/loop.sh --max-iters 3 --goal "verify-green"

arch:
	bash scripts/arch_check.sh

test:
	go test -race -v ./...

build:
	go build -o bin/risk-service ./cmd/risk-service
	go build -o bin/authz-probe ./cmd/authz-probe
	go build -o bin/risk-replay ./cmd/risk-replay

run:
	go run ./cmd/risk-service -addr=:8080 -rules-dir=./configs/rules

demo: build
	./bin/authz-probe --demo

docker:
	docker build -f deploy/Dockerfile -t risk-platform:latest .
