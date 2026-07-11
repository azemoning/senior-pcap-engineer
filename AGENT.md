# AGENT.md — AI Agent Guide for spe (Senior PCAP Engineer)

## Project Overview

`spe` is a standalone Go CLI tool for automated packet capture across multiple Kubernetes pods. It captures traffic in parallel using ephemeral debug containers, with merged pcap output, JSON flow logs, and optional S3 upload.

## Architecture

```
main.go                    # Entry point
cmd/                       # Cobra CLI commands (root, start, list, stop, export)
internal/
  k8s/                     # Kubernetes client wrapper
  resolver/                # Pod target resolution (labels, globs, services)
  capture/                 # Capture engine (ephemeral, fallback, orchestration)
  output/                  # Output pipeline (pcap fanout, merge, JSON flow logs)
  session/                 # Session management (save/load/list)
  upload/                  # S3 upload
```

## Tech Stack

- **Language:** Go 1.22+
- **CLI:** github.com/spf13/cobra
- **K8s:** k8s.io/client-go, k8s.io/api, k8s.io/apimachinery
- **Pcap:** github.com/google/gopacket
- **S3:** github.com/aws/aws-sdk-go-v2
- **Glob:** github.com/gobwas/glob

## Build & Test

```bash
make build          # Build binary
make test           # Run all tests
make test-short     # Skip integration tests
make lint           # Run go vet
```

## Key Design Decisions

1. **No cluster components** — pure client-side tool, no DaemonSet or operator
2. **Ephemeral containers** — primary capture mechanism (K8s 1.23+), fallback to direct exec
3. **Parallel fan-out** — one goroutine per target pod, merged by timestamp if needed
4. **BPF filters** — passed directly to tcpdump for kernel-level filtering
5. **Session persistence** — JSON files in `~/.spe/sessions/` for history

## CLI Usage

```bash
spe start --namespace prod --label "app=api" --duration 2m
spe start --pod "web-*" --filter "port 8080" --mode merge
spe start --service api-gateway --format both --upload s3://bucket/path
spe list
spe stop <session-id>
spe export <session-id> --upload s3://bucket/path
```

## Contributing

- Follow Go conventions and existing code style
- Write tests before implementation (TDD)
- Keep functions focused and small
- Use meaningful error messages with context
- Do not commit secrets, kubeconfig files, or capture data
- **Go version must stay at 1.22** — do not let `go mod tidy` bump it (Go 1.26 toolchain auto-bumps; always revert to `go 1.22` after running tidy)
