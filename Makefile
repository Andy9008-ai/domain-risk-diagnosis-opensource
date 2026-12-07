.PHONY: build test vet run check fmt clean

build:
	go build ./...
	go build -o bin/risk-server ./cmd/server

test:
	go test -count=1 ./...

vet:
	go vet ./...

run:
	go run ./cmd/server -addr :8080

check:
	go run ./cmd/server -check $(DOMAIN)

fmt:
	gofmt -l -w .

clean:
	rm -rf bin
