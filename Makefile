BINARY_NAME=spe
VERSION=$(shell git describe --tags --always --dirty 2>/dev/null || echo "dev")

.PHONY: build test clean lint

build:
	go build -ldflags "-X main.version=$(VERSION)" -o $(BINARY_NAME) .

test:
	go test ./... -v -count=1

test-short:
	go test ./... -short -count=1

lint:
	go vet ./...

clean:
	rm -f $(BINARY_NAME)
