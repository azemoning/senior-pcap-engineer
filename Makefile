BINARY_NAME=spe
VERSION=$(shell git describe --tags --always --dirty 2>/dev/null || echo "dev")
GOFLAGS=-ldflags "-X main.version=$(VERSION)"

.PHONY: build test test-short clean install lint

build:
	go build $(GOFLAGS) -o $(BINARY_NAME) .

test:
	go test ./... -v -count=1

test-short:
	go test ./... -v -short -count=1

clean:
	rm -f $(BINARY_NAME)

install:
	go install $(GOFLAGS) .

lint:
	go vet ./...
