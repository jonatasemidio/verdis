# Verdis

> **Mission control where agents ship proven work.**

Verdis is a standalone, Fly.io-ready visual control plane for deterministic AI agent orchestration. It compiles any business requirement into a deterministic Event Storming DAG (`spec.dag.v2` with reproducible `specHash`), allocates the exact minimum number of specialized agents (routing deterministic schema/contract work to `$0 DIRECT` runners), enforces cryptographic Ed25519 Gate 0 sealing, orchestrates parallel execution over live `O(delta)` SSE telemetry, routes human approvals to `/my-missions`, enforces FinOps budget circuit-breakers, and seals offline-verifiable Ed25519 Proof Vault bundles.

## Key Capabilities

- **Deterministic Requirement-to-DAG Compiler:** Turns any business brief and requirement list (healthcare, logistics, energy, SaaS, finance) into Bounded Contexts, Commands, Events, Policies, Read Models, and Hotspots (`spec.dag.v2`) with deterministic flow IDs and reproducible `specHash`.
- **Deterministic Allocation:** Routes schema/contract/validation work to `$0 DIRECT`, allocates 1 scoped agent per `DELEGATED` flow, and assigns governance/compliance gates to `HUMAN_ONLY`.
- **Dual-Persona Mission Control:**
  - **Control Plane (`/control-plane`):** Conceive & Compile, Interactive SVG DAG + Accessible Table, Cryptographic Pre-Run Seal (with Pre-Seal `409` guard), Parallel SSE Execution, FinOps Budget Circuit-Breaker (`ESCALATE.FINOPS_BUDGET_BREACH`), Claim vs. Proof anti-Potemkin auditing, SCIM revocation, SSRF-guarded Webhooks, and Offline Proof Vault with 1-byte tamper detection.
  - **My Missions (`/my-missions`):** Isolated operator workspace scoped strictly to the logged-in human, with proactive `$0` pause and 1-click Ed25519 Decision Inbox.
- **Pluggable External Verification Engine (`VerificationEnginePort`):**
  - Connects out-of-process to any compatible verification CLI via `VERDIS_ENGINE_BIN` (`verify-stdin` receiving `verdis.verifier.v1` JSON over `stdin` with CWE-526 sanitized child environment — zero secrets leaked, zero `argv` exposure).
  - Ships with `BuiltinSandboxVerificationEngine` for instant standalone demos on Fly.io.
- **Production Persistence & Hardening:**
  - Durable SQLite WAL (`node:sqlite`, versioned `schema_migrations`, atomic `BEGIN IMMEDIATE`/`COMMIT`/`ROLLBACK`).
  - AES-256-GCM encryption of managed private keys at rest in SQLite (fail-fast in `NODE_ENV=production` if `VERDIS_MASTER_KEY` is missing or `< 32` chars; zero raw key files on disk — CWE-732 clean).
  - Optional Bearer AuthN & Admin RBAC (`VERDIS_API_TOKEN`, `VERDIS_ADMIN_TOKEN`), bounded sliding-window rate limiter (`trustProxy: true`), RFC 7807 Problem Details errors, Prometheus `/metrics`, and `/healthz`.
  - SSRF-hardened HTTP webhook dispatcher (blocks RFC 1918, `169.254.*`, `metadata.google.internal`, DNS rebinding, and `redirect: 'error'`), HMAC-SHA256 `x-verdis-signature-256` signing, and retryable SQLite outbox.
  - SCIM principal revocation (`403 PRINCIPAL_REVOKED`) and external Ed25519 public key registration bound to single-use `nonce` + `spec_hash` (preventing vault overwrite with `409 EXTERNAL_KEY_REQUIRED`).
  - Pinned-issuer offline Proof Vault verification checking SHA-256 payload digest, vault Ed25519 signature, AND inner Gate 0 Ed25519 seal.

## Quick Start (Local)

```bash
npm install
npm run build
npm start
# Open http://127.0.0.1:8080
```

## Plugging an External Verification Engine (`VERDIS_ENGINE_BIN`)

Verdis invokes `$VERDIS_ENGINE_BIN verify-stdin` with a sanitized environment (`PATH`, `HOME`, `TMPDIR`, `LANG`, `LC_ALL`, `NO_COLOR`) and streams JSON on `stdin`:

```json
{
  "protocolVersion": "verdis.verifier.v1",
  "missionId": "msn-...",
  "flowCode": "FLW-02",
  "mode": "DELEGATED",
  "claimSummary": "...",
  "artifactContent": "..."
}
```

The verifier prints JSON on `stdout` and exits `0`:

```json
{ "status": "PROVEN", "findings": [] }
```

## Deploy to Fly.io

```bash
fly launch --copy-config --no-deploy
fly volumes create verdis_data --size 1 --region gru
fly secrets set \
  VERDIS_MASTER_KEY="$(openssl rand -hex 32)" \
  VERDIS_API_TOKEN="$(openssl rand -hex 24)" \
  VERDIS_ADMIN_TOKEN="$(openssl rand -hex 24)"
fly deploy
```

> **SQLite WAL Backups:** Fly.io takes daily automatic volume snapshots of `verdis_data` (`/data`). For point-in-time recovery, pair `/data/verdis.db` with Litestream to S3/R2.

## Verification & License Policy

```bash
npm run typecheck
npm test
npm run build
npm run audit:licenses
```

Licensed under [Apache-2.0](./LICENSE).
