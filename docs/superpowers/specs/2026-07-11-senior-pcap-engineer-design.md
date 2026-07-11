# senior-pcap-engineer Design Spec

**Date:** 2026-07-11
**Status:** Draft
**Use Cases:** Troubleshooting + Security Forensics

## Overview

`senior-pcap-engineer` is a standalone Go CLI tool for automated packet capture across multiple Kubernetes pods, namespaces, and worker nodes. It combines the best features of ksniff, kubeshark, and Cilium Hubble into a single CLI-driven tool — without requiring any cluster-side components (DaemonSet, operator, etc.).

**Value proposition over ksniff:**
- Native multi-pod capture with parallel fan-out
- Composable targeting: label selectors + pod name patterns + service-based
- Merged pcap mode for unified timeline analysis across pods
- Structured JSON flow logs for SIEM/ELK ingestion
- Session management (list/stop/export)
- Optional S3/GCS upload for forensics retention

## CLI Interface

### Command Structure

```
senior-pcap-engineer start [flags]           # Start a capture session
senior-pcap-engineer list                    # List running/completed captures
senior-pcap-engineer stop <session-id>       # Stop a running capture
senior-pcap-engineer export <session-id>     # Upload to S3/GCS
```

Can also be invoked as a kubectl plugin: `kubectl senior-pcap-engineer start ...`

### Targeting Flags (composable, AND logic)

| Flag | Description | Example |
|------|-------------|---------|
| `--pod` | Pod name glob pattern | `--pod "web-*"` |
| `--namespace` | Namespace(s) | `--namespace prod` or `--namespace "kube-system,default"` |
| `--label` | Label selector | `--label "app=api,env=prod"` |
| `--service` | Service name(s) | `--service api-gateway` |

All flags compose with AND logic. If multiple are specified, a pod must match all criteria.

**Namespace behavior:**
- If `--namespace` is specified, all targeting is scoped to those namespace(s)
- If `--namespace` is omitted, defaults to the current kubeconfig context's namespace
- `--service` without `--namespace` searches only the current namespace

### Capture Flags

| Flag | Description | Default |
|------|-------------|---------|
| `--duration` | Time limit | none (until Ctrl+C) |
| `--packets` | Packet count limit | none (until Ctrl+C) |
| `--filter` | BPF filter expression | none (capture all) |
| `--mode` | `fanout` or `merge` | `fanout` |
| `--format` | `pcap`, `json`, or `both` | `pcap` |
| `--output` | Local output directory | `./spe-<timestamp>/` |
| `--upload` | Remote storage URL | none |
| `--debug-image` | Ephemeral container image | `nicolaka/netshoot` |

**Stop conditions:** Time-based, packet-count, or Ctrl+C — whichever hits first.

### Example Invocations

```bash
# Troubleshoot: capture 2 minutes of traffic from all api pods in prod
senior-pcap-engineer start --namespace prod --pod "api-*" --duration 2m --filter "port 8080"

# Forensics: capture from pods matching labels, merge into single timeline, upload
senior-pcap-engineer start --label "app=payment" --namespace prod \
  --mode merge --duration 10m --format both \
  --upload s3://forensics/case-42

# Service capture: all pods behind a service
senior-pcap-engineer start --service api-gateway --namespace prod \
  --filter "tcp" --duration 5m

# List past captures
senior-pcap-engineer list

# Stop a running capture
senior-pcap-engineer stop spe-20260711-a3f2

# Export a completed capture to S3
senior-pcap-engineer export spe-20260711-a3f2 --upload s3://forensics/
```

## Architecture

```
┌─────────────────────────────────────────────────────┐
│               senior-pcap-engineer                  │
│                    (CLI binary)                      │
├─────────────────────────────────────────────────────┤
│                                                     │
│  ┌──────────┐  ┌──────────┐  ┌──────────────────┐  │
│  │ Target   │  │ Capture  │  │ Output           │  │
│  │ Resolver │  │ Engine   │  │ Pipeline         │  │
│  └────┬─────┘  └────┬─────┘  └────────┬─────────┘  │
│       │              │                 │            │
└───────┼──────────────┼─────────────────┼────────────┘
        │              │                 │
        ▼              ▼                 ▼
   K8s API        kubectl exec      Local filesystem
   (client-go)    → tcpdump         + optional S3
```

### Module 1: Target Resolver

**Input:** CLI flags (labels, pod patterns, service names, namespaces)
**Output:** List of `PodTarget{Name, Namespace, Node, ContainerID}`

**Resolution logic:**
1. For `--service`: query K8s Endpoints API → resolve to pod list
2. For `--label`: use label selector via K8s API
3. For `--pod`: list pods in namespace, match with glob pattern
4. Compose all matches with AND logic
5. Deduplicate across targeting methods

Uses `k8s.io/client-go` for all K8s API calls.

### Module 2: Capture Engine

**Input:** Resolved pod list, capture flags
**Output:** Raw pcap files, one per pod

**Capture mechanism — Primary path (K8s 1.23+):**

Ephemeral containers attach a debug container (`nicolaka/netshoot`) into the target pod's network namespace. The app container is untouched — no restart, no side effects.

For each target pod (parallel goroutines):
1. Create ephemeral container via K8s API targeting the pod's network namespace
2. Exec `tcpdump -w - -s 0 <bpf-filter>` inside the ephemeral container
3. Stream pcap bytes back over the exec connection
4. Write to `<output-dir>/<namespace>/<pod-name>.pcap`
5. On capture stop: send SIGINT to tcpdump, wait for clean exit, delete ephemeral container

**Capture mechanism — Fallback path (K8s < 1.23):**

1. Exec directly into the target container
2. Check if tcpdump exists — if yes, use it
3. If not, copy a static tcpdump binary into `/tmp` via `kubectl cp`
4. Run tcpdump, clean up binary when done

**Auto-detection:** CLI checks K8s server version and ephemeral container API availability to choose the path automatically.

**Stop conditions:**
- `--duration N` — timer goroutine fires after N seconds, sends SIGINT to all tcpdump processes
- `--packets N` — passes `-c N` flag to tcpdump directly; tcpdump exits after N packets
- Ctrl+C — signal handler sends SIGINT to all tcpdump processes
- Whichever triggers first stops all captures

### Module 3: Output Pipeline

**Mode: fanout (default)**
- Pcap files stay separate, one per pod
- Output: `<dir>/<namespace>/<pod-name>.pcap`

**Mode: merge**
- Read all pod pcaps, merge by timestamp into single file
- Output: `<dir>/merged.pcap`
- Uses `gopacket` to read all pcap files, sort packets by timestamp, write merged output
- Unified timeline for Wireshark analysis

**Format: pcap (default)**
- Just the pcap files

**Format: json**
- Parse pcap with `gopacket`
- Extract flow tuples (5-tuple: src IP, dst IP, src port, dst port, protocol)
- Aggregate per flow: packet count, byte count, first/last seen, TCP flags
- Resolve pod name/namespace by matching captured IP → pod list from K8s API
- Output: `<dir>/flows.json` (JSON lines, one per flow)

**Format: both**
- Pcap + JSON side by side

**Upload:**
- If `--upload s3://bucket/path` specified, push output directory to S3
- Uses `github.com/aws/aws-sdk-go-v2`
- Preserves directory structure in S3 key prefix

### JSON Flow Log Schema

```json
{
  "session_id": "spe-20260711-a3f2",
  "timestamp": "2026-07-11T14:32:01.123Z",
  "src_pod": "api-gateway-7d8f9",
  "src_namespace": "prod",
  "src_ip": "10.244.1.5",
  "src_port": 48230,
  "dst_pod": "payment-svc-3c2a1",
  "dst_namespace": "prod",
  "dst_ip": "10.244.2.8",
  "dst_port": 8080,
  "protocol": "TCP",
  "packets": 142,
  "bytes": 28400,
  "first_seen": "2026-07-11T14:32:01.123Z",
  "last_seen": "2026-07-11T14:32:05.456Z",
  "flags": ["SYN", "ACK", "PSH", "FIN"]
}
```

### Session Management

Each capture gets a session ID: `spe-<date>-<short-hash>`

Session metadata stored in `~/.senior-pcap-engineer/sessions/<id>.json`:
```json
{
  "id": "spe-20260711-a3f2",
  "started_at": "2026-07-11T14:30:00Z",
  "ended_at": "2026-07-11T14:35:00Z",
  "status": "completed",
  "flags": {
    "namespace": "prod",
    "pod": "api-*",
    "duration": "2m",
    "filter": "port 8080",
    "mode": "fanout",
    "format": "both"
  },
  "targets": ["api-gateway-7d8f9", "api-worker-2a3b4"],
  "output_dir": "./spe-20260711-a3f2/",
  "uploaded_to": null
}
```

- `list` — reads sessions directory, displays table
- `stop` — reads PID from session file, sends SIGINT
- `export` — triggers S3 upload for completed session

## Dependencies

**External:**
- `kubectl` — for exec into pods/ephemeral containers
- K8s cluster access — kubeconfig or in-cluster config

**Go libraries:**
- `k8s.io/client-go` — K8s API (pod listing, ephemeral containers, exec)
- `github.com/google/gopacket` — pcap parsing, flow aggregation
- `github.com/aws/aws-sdk-go-v2` — S3 upload (optional)
- `github.com/spf13/cobra` — CLI framework
- `github.com/gobwas/glob` — pod name glob matching

**Container image (ephemeral containers):**
- `nicolaka/netshoot` — default debug image (has tcpdump, tshark, etc.)
- Configurable via `--debug-image` flag

## Out of Scope (v2+)

- Event-driven capture (auto-capture on pod restart, error spike, security alert)
- REST/gRPC API for programmatic access
- Traffic summary/report generation
- Capture history search
- Web UI
