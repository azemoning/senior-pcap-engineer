FROM golang:1.24-alpine AS builder

WORKDIR /build

COPY go.mod go.sum ./
RUN go mod download

COPY . .
RUN CGO_ENABLED=0 go build -ldflags "-s -w -X main.version=$(git describe --tags --always --dirty 2>/dev/null || echo dev)" -o spe .

FROM alpine:3.20

RUN apk add --no-cache ca-certificates tcpdump

COPY --from=builder /build/spe /usr/local/bin/spe

ENTRYPOINT ["spe"]
