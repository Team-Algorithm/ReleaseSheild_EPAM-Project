# ReleaseShield Hardened Verification Sandbox

This directory contains `sandbox.Dockerfile`, used by Stage 3 & Stage 4 (`sandbox-verifier.ts`) to isolate patch application, security rescanning, builds, and test execution.

## Security Boundary Note
Containers share the host kernel and container runtime; they are **not** an absolute security boundary. The host kernel and Docker daemon remain part of the Trusted Computing Base (TCB).

All container runs enforce:
- Non-root UID/GID (`10001:10001`)
- `--network=none` (zero outbound network egress)
- `--read-only` root filesystem with restricted `--tmpfs /tmp:rw,noexec,nosuid,size=256m`
- `--cap-drop=ALL` and `--security-opt=no-new-privileges:true`
- `--pids-limit=256`, `--memory=1g`, `--cpus=1`
- No Docker socket mount, no SSH agent forwarding, no host credential mounts

## Resolving Pinned Digests & Checksums Before Building

1. Resolve the immutable `node:20-bookworm-slim` digest:
   ```bash
   docker buildx imagetools inspect node:20-bookworm-slim
   ```
2. Fetch official SHA-256 checksums for the pinned scanner versions (`trivy_0.76.1_checksums.txt`, `gitleaks_8.30.1_checksums.txt`) and an exact commit SHA from `semgrep/semgrep-rules`.
3. Build the pinned image:
   ```bash
   docker build \
     -f docker/sandbox.Dockerfile \
     --build-arg NODE_BASE_DIGEST=sha256:<digest> \
     --build-arg TRIVY_VERSION=0.76.1 \
     --build-arg TRIVY_SHA256=<trivy_tar_sha256> \
     --build-arg GITLEAKS_VERSION=8.30.1 \
     --build-arg GITLEAKS_SHA256=<gitleaks_tar_sha256> \
     --build-arg SEMGREP_VERSION=1.182.1 \
     --build-arg SEMGREP_RULES_COMMIT=<commit_sha> \
     -t releaseshield-sandbox:latest .
   ```

## Scanner Updates & Trivy DB Freshness
Rebuild with `--no-cache` when updating Trivy's offline vulnerability DB (`trivy-cache/db/metadata.json`) or bumping `SEMGREP_RULES_COMMIT`. `sandbox-verifier.ts` fails closed when the Trivy DB is missing or older than the configured freshness limit.
