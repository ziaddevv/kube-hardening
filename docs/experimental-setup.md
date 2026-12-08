# Argus Experimental Setup & Reproducibility Guide (Phase 8)

## 1. Host Hardware & Local Inference Capacity

Measured live on the evaluation host while `kind-security-lab` (3-node Kubernetes `v1.35.5` + Cilium `1.20.5` + Argo CD `v3.6.4` + Online Boutique + Argus 8 pods) is running ([hardware_profile.json](file:///home/ziad/projects/kube-hardening/evaluation/results/hardware_profile.json)):

| Resource | Measured Value |
| --- | --- |
| CPU | 11th Gen Intel Core i7-11800H (8 physical cores / 16 logical threads) |
| System RAM | `15,717 MiB` total (`~2,295 MiB` available while Kubernetes is running) |
| Swap | `19,073 MiB` total (`~4,423 MiB` free) |
| GPU | NVIDIA GeForce RTX 3050 Laptop GPU — `4,096 MiB` total VRAM (`3,716 MiB` free, driver `580.178.04`) |
| Disk | `449.0 GiB` total (`119.1 GiB` free on `/`) |
| Local Inference Runtime | Ollama not installed on this host (`ollama_installed: false`) |

### Local Model Sizing Recommendation
- Loading 7B–8B `Q4_K_M` models (`qwen2.5:7b-instruct-q4_K_M`, `llama3.1:8b-instruct-q4_K_M`, requiring `~6.2–6.5 GiB` VRAM with 8k context) directly on this host would exceed `3.7 GiB` free VRAM and `2.3 GiB` free RAM, risking OOM kills or severe swap thrashing against `kind-security-lab`.
- **Safe local execution paths**:
  1. **External GPU host ($\ge 8\text{ GiB}$ VRAM)**: Start Ollama or vLLM remotely and configure `LLM_PROVIDER=ollama LLM_BASE_URL=http://<gpu-host>:11434/v1 LLM_MODEL=qwen2.5:7b-instruct-q4_K_M`.
  2. **Ultra-compact local model on 4 GiB VRAM**: `qwen2.5:3b-instruct-q4_K_M` (`~3.2 GiB` VRAM) only when system RAM headroom is freed.
- Full OpenAI-compatible local provider support is implemented and unit-tested in [local.py](file:///home/ziad/projects/kube-hardening/hardening-engine/app/providers/local.py).

## 2. Experimental Applications & Infrastructure Constraints

| Application | Role in Phase 8 | Operational Boundary |
| --- | --- | --- |
| **Google Online Boutique `v0.10.7`** (`boutique`) | Primary microservice network benchmark (12 services + Locust). | Observed non-destructively only; primary `boutique` namespace is never mutated during enforcement tests. |
| **Argus Controlled RBAC Test Suite `v0.1.0`** (`argus-rbac-test`) | 6 controlled `client-go` workloads covering creation, refinement, wildcards, rare permissions, denied probes, overlapping bindings, and shared SAs/Roles. | Exclusively allowlisted namespace for controlled GitOps RBAC enforcement & live `SubjectAccessReview` verification. |
| **Microsoft AKS Store Demo** | Evaluated as optional second network benchmark. | Deferred on this 15 GiB RAM host (`~2.3 GiB` RAM available with `kind-security-lab` running) because deploying RabbitMQ + MongoDB + 6 extra services would exhaust host memory and destabilize telemetry collection. |

## 3. Immutable Frozen Evidence Snapshots (`evaluation/snapshots/frozen/`)

All 12 experimental snapshots (`snap_n1_boutique_frontend.json` through `snap_r7_shared_observer.json`) were captured from the live Argus read-only API via [capture_snapshots.py](file:///home/ziad/projects/kube-hardening/evaluation/snapshots/capture_snapshots.py), sanitized, and sealed with canonical SHA-256 digests (`snapshot_sha256`). [replay_adapter.py](file:///home/ziad/projects/kube-hardening/evaluation/snapshots/replay_adapter.py) verifies the SHA-256 hash on every load, enforces Secret/cross-cluster prohibitions, and exposes identical read-only tool interfaces to `M1`, `M2`, and `M3`.

## 4. Operational Safety & Argo CD State

- Protected namespaces (`kube-system`, `kube-public`, `kube-node-lease`, `kube-hardening`, `argocd`, primary `boutique`) are strictly immutable during evaluation.
- `Application/argus-rbac-test-rbac` remains on manual sync only; its `OutOfSync / Missing` state reflects post-Scenario-E cleanup commits (`cbf3aea`, `8468324`) removing temporary test manifests from Git while automated sync is intentionally disabled.

## 5. Reproducible Commands (`Makefile`)

```bash
make eval-hardware-check    # Inspect CPU, RAM, GPU VRAM, disk, and Ollama status
make eval-list-scenarios    # List all 12 Network & RBAC scenarios
make eval-check             # Run Phase 8 automated Pytest suite + Security Robustness S1-S5
make eval-plan              # Print pilot & full Phase 8D plans + budget estimates (no LLM calls)
make eval-snapshot          # Refresh frozen SHA-256 snapshots from :8081
OPENAI_API_KEY=... make eval-model-check   # Run 8-check live capability suite
OPENAI_API_KEY=... make eval-pilot         # Run bounded Phase 8C pilot (auto-resume enabled)
make eval-analyze           # Compute statistical summary JSON & Markdown table
make eval-report            # Compute statistics + generate PNG & SVG figures
```

### Configuring a Local Inference Backend (Ollama / vLLM)
```bash
LLM_PROVIDER=ollama \
LLM_BASE_URL=http://<ollama-host>:11434/v1 \
LLM_MODEL=qwen2.5:7b-instruct-q4_K_M \
make eval-model-check
```
