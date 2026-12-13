.PHONY: test build run demo docker

test:
	go test -race -v ./...

build:
	go build -o bin/risk-service ./cmd/risk-service
	go build -o bin/authz-probe ./cmd/authz-probe

run:
	go run ./cmd/risk-service -addr=:8080 -rules-dir=./configs/rules

demo: build
	./bin/authz-probe --demo

docker:
	docker build -f deploy/Dockerfile -t risk-platform:latest .
