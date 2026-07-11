# Contributing to Senior PCAP Engineer (spe)

## Getting started

1. Fork the repo
2. Clone your fork
3. Create a feature branch: `git checkout -b my-feature`
4. Make your changes
5. Run tests: `make test`
6. Commit with a clear message
7. Push and open a PR

## Development setup

```bash
# Prerequisites: Go 1.24+, Docker, kubectl

make build          # Build binary
make test-short     # Unit tests
make test           # Full tests (needs kind cluster)
make lint           # go vet
```

## Code style

- Follow existing patterns in the codebase
- Write tests first (TDD)
- Keep functions small and focused
- Wrap errors with context: `fmt.Errorf("doing thing: %w", err)`
- Don't commit secrets, kubeconfig files, or capture data

## Project structure

```
main.go                    # Entry point
cmd/                       # Cobra CLI commands
internal/
  k8s/                     # Kubernetes client wrapper
  resolver/                # Pod target resolution
  capture/                 # Capture engine
  output/                  # Output pipeline (pcap, merge, JSON)
  session/                 # Session management
  upload/                  # S3 upload
```

## Pull requests

- One feature or fix per PR
- Include tests for new code
- Update README if you add CLI flags
- Make sure `make test-short` and `make lint` pass before pushing

## Issues

Open a GitHub Issue with:
- Steps to reproduce
- Output from `spe --version`, `go version`, `kubectl version`
- The `spe start` command you ran and the error output

## License

By contributing, you agree that your contributions will be licensed under the MIT License.
