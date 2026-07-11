# Contributing to Senior PCAP Engineer (spe)

Thanks for your interest in contributing to Senior PCAP Engineer (spe)!

## Getting Started

1. Fork the repository
2. Clone your fork
3. Create a feature branch: `git checkout -b my-feature`
4. Make your changes
5. Run tests: `make test`
6. Commit with a clear message
7. Push and open a PR

## Development Setup

```bash
# Prerequisites
# - Go 1.24+
# - Docker (for kind cluster e2e tests)
# - kubectl

# Build
make build

# Run unit tests
make test-short

# Run all tests (requires kind cluster)
make test

# Lint
make lint
```

## Code Guidelines

- Follow Go conventions and existing code style
- Write tests before implementation (TDD)
- Keep functions focused and small
- Use meaningful error messages with context: `fmt.Errorf("doing thing: %w", err)`
- Do not commit secrets, kubeconfig files, or capture data

## Project Structure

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

## Pull Requests

- Keep PRs focused — one feature or fix per PR
- Include tests for new functionality
- Update README if adding new CLI flags or features
- Ensure `make test-short` and `make lint` pass before submitting

## Reporting Issues

- Use GitHub Issues
- Include steps to reproduce
- Include `spe --version`, Go version, and Kubernetes version
- If reporting a capture issue, include the `spe start` command and error output

## License

By contributing, you agree that your contributions will be licensed under the MIT License.
