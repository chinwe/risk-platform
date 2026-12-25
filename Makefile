.PHONY: doctor verify loop arch doc-check bench test e2e build run demo docker

doctor:
	bash "$(CURDIR)/scripts/doctor.sh"

verify:
	bash "$(CURDIR)/scripts/verify.sh"

loop:
	bash "$(CURDIR)/scripts/loop.sh" --max-iters 3 --goal "verify-green"

arch:
	bash "$(CURDIR)/scripts/arch_check.sh"

doc-check:
	bash "$(CURDIR)/scripts/doc_check.sh"

bench:
	bash "$(CURDIR)/scripts/bench_gate.sh"

test:
	go test -race -v ./...

e2e:
	go test -race -v ./test/e2e/...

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
