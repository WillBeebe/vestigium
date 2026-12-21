<p align="center">
  <img src="assets/logo.svg" width="72" height="72" alt="Vestigium" />
</p>

<h1 align="center">Vestigium</h1>

<p align="center">
  <em>ves·ti·gi·um</em> (Lat. “trace”) — <strong>One test result expired at midnight. What still stands?</strong><br />
  Evidence-dependency tracing and selective upstream-first rechecks so untouched branches stay standing.
</p>

<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="assets/stack-dark.svg" />
    <source media="(prefers-color-scheme: light)" srcset="assets/stack-light.svg" />
    <img src="assets/stack-dark.svg" width="840" height="176" alt="Vestigium dark header plate: The cold trail — etched parchment contour rings and dotted amber survey fork on pine green" />
  </picture>
</p>

> The release recommendation relied on a safety review. The safety review relied on that test. Both need another look. The independent build comparison took a different path — leave it alone.
>
> Vestigium follows the evidence through your claims and puts the rechecks in order, starting at the source, so you can walk away from work you know you do not need to repeat.

<p align="center">
  <a href="https://vestigium.fyi">Website</a> ·
  <a href="site/agents.md">Agent Brief</a> ·
  <a href="#quickstart--cli-commands">Quickstart</a> ·
  <a href="#automatic-rechecks-with-nectere">Rechecks with Nectere</a> ·
  <a href="#current-limits">Limits</a> ·
  <a href="https://catena.fyi/#collection">Tier 0 · Catena collection</a>
</p>

<p align="center">
  <a href="https://catena.fyi/">Catena 1.0</a> ·
  <a href="https://comlink.fyi/">Comlink</a> ·
  <a href="https://nexum.fyi/">Nexum</a> ·
  <a href="https://fari.fyi/">Fari</a> ·
  <a href="https://nectere.fyi/">Nectere</a> ·
  <a href="https://speculum.fyi/">Speculum</a> ·
  <a href="https://catena.fyi/atlas.html">Atlas</a> ·
  <a href="https://catena.fyi/engineering.html">Engineering</a>
</p>

Experimental evidence-backed agent memory library and CLI (`github.com/WillBeebe/vestigium`), written in Go 1.26 using only the Go standard library.

`vestigium` persists a versioned JSON directed acyclic graph (`vestigium/v1`) of claims backed by SHA-256 evidence digests, authorship metadata, explicit dependencies, confidence scores in `[0, 1]`, and explicit UTC expiry timestamps. Whenever an upstream claim changes or expires at an explicit evaluation timestamp, `vestigium` transitively marks downstream dependents stale and computes a deterministic, topologically sorted revalidation queue.

## Features

- **Versioned atomic persistence (`vestigium/v1`)**: `Save` writes to a temporary file in the target directory, fsyncs, closes, and atomically renames into place; `Load` strictly decodes (`DisallowUnknownFields`, single JSON document) and validates schema version, field invariants, dependency references, and acyclicity.
- **Strict graph integrity**: Rejects self-dependencies, multi-hop cycles (on `Add`, `Revise`, and `Load`), missing dependency references, duplicate dependencies, invalid SHA-256 digests, out-of-range/NaN/Inf confidences, empty authors, and zero timestamps.
- **Deterministic explicit-time evaluation**: `RevalidationQueue(now)`, `StaleAt(now)`, `Provenance(id, now)`, and `SummaryAt(now)` require an explicit `time.Time` so expiry checks (`now >= expiry`) are reproducible across runs and tests.
- **Transitive invalidation & snapshot verification**: Each claim snapshots its direct dependencies' `(revision, evidence_sha256)`. Revising an upstream claim bumps its revision and transitively marks downstream dependents stale; reopening also detects silent snapshot mismatches.
- **Sorted revalidation queue**: Stale claims are ordered upstream-first by `(topological_depth asc, expiry asc, claim_id asc)` so every stale dependency is scheduled ahead of its dependents.
- **Speculum capsule & receipt ingestion**: `IngestCapsule`, `IngestReceipt`, and `IngestSpeculumReceipt` verify `.speculum` deterministic ZIP archives (`seal.faris` Ed25519 signature against pinned public keys, `tree_sha256`, `disclosure/redactions.json`, `.farix` entries, and `revocations/*`) as well as Speculum/Nectere JSON receipts (`speculum/comparison-report/v1`, `speculum/quorum-report/v1`, `nectere/reproduction-receipt/v1`, `speculum/receipt/v1`), mapping source, recipe, toolchain/environment, dependencies, model, signing identities, and test suite inputs into the claim DAG using only the Go standard library.
- **Credential & claim revocation**: `RevokeClaim`, `RevokeIdentity`, and `Revoke` (verifying signed `speculum/revocation/v1` records) mark claims `revoked` (`ReasonRevoked`) and transitively cascade `upstream_revoked` (`ReasonUpstreamRevoked`) to downstream dependents.
- **Selective re-reproduction planning**: `BuildReproPlan` computes a topologically ordered selective re-reproduction queue when any input or dependency changes, expires, or is revoked, while keeping unaffected fresh subgraphs untouched.

## Automatic rechecks with Nectere

Run [Nectere's recheck command](https://github.com/WillBeebe/nectere/blob/main/docs/VESTIGIUM.md) against the graph you already use. The operator's bindings file chooses which pipelines can run and which node supplies each claim's evidence.

```sh
dag-ctl recheck --graph memory.json --bindings bindings.json --plan
dag-ctl recheck --graph memory.json --bindings bindings.json --watch
```

The watcher checks for revisions and expiry. It verifies accepted Nexum handoffs before refreshing the affected claims. Leave manually maintained sources unbound and use `vestigium revise` when their evidence changes.

Use `vestigium.Update(path, func(g *vestigium.Graph) error { ... })` for read-modify-write operations shared with the CLI or watcher. It opens the latest graph under a writer lock, starts an empty graph if the file is absent, and commits only when the callback succeeds and validation passes. Keep the callback short. Do external work before entering it, compare your input revisions inside it, and avoid calling `Save` or another `Update` for the same path from the callback. `Save` alone replaces the entire graph, including changes made since an earlier `Load`.

## Quickstart & CLI Commands

### 1. Offline Demo (Legatus `agent-report/v1` format)

Runs completely offline with no flags in a temporary directory, persists and reopens a graph, revises an upstream claim (`src-api-spec`), and proves transitive invalidation of two dependents (`svc-auth-policy` and `deploy-readiness`) while leaving an unrelated claim (`ops-budget-cap`) fresh:

```bash
go run ./cmd/vestigium demo
```

Stdout is a single JSON object matching `agent-report/v1`:

```json
{"schema":"agent-report/v1","project":"vestigium","status":"ok","summary":"...","result":{...}}
```

### 2. Managing Your Own Graph File

Add claims to a local JSON file (created automatically on first `add`), inspect provenance, revise an upstream claim, and query the sorted revalidation queue at explicit timestamps:

```bash
# Add an upstream root claim (you can also pass -evidence-file /path/to/file instead of -sha256)
go run ./cmd/vestigium add \
  -file ./memory.json \
  -id api-spec \
  -statement "Admin API requires bearer JWT" \
  -sha256 2cf24dba5fb0a30e26e83b2ac5b9e29e1b161e5c1fa7425e73043362938b9824 \
  -author spec-agent \
  -confidence 0.96 \
  -expiry 2026-12-14T12:00:00Z \
  -at 2026-12-13T12:00:00Z

# Add a direct dependent and a transitive dependent
go run ./cmd/vestigium add \
  -file ./memory.json \
  -id auth-policy \
  -statement "Gateway RBAC derived from api-spec" \
  -sha256 486ea46224d1bb4fb680f34f7c9ad96a8f24ec88be73ea8e5a6c65260e9cb8a7 \
  -author policy-agent \
  -deps api-spec \
  -confidence 0.92 \
  -expiry 2026-12-14T18:00:00Z \
  -at 2026-12-13T12:00:00Z

go run ./cmd/vestigium add \
  -file ./memory.json \
  -id deploy-gate \
  -statement "Release checklist verified against auth-policy" \
  -sha256 9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08 \
  -author release-agent \
  -deps auth-policy \
  -confidence 0.90 \
  -expiry 2026-12-14T18:00:00Z \
  -at 2026-12-13T12:00:00Z

# Inspect full upstream provenance of deploy-gate at an explicit time
go run ./cmd/vestigium provenance -file ./memory.json -id deploy-gate -at 2026-12-13T12:05:00Z

# Revise the upstream claim -> transitively invalidates auth-policy and deploy-gate
go run ./cmd/vestigium revise \
  -file ./memory.json \
  -id api-spec \
  -statement "Admin API now requires mTLS" \
  -sha256 e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855 \
  -at 2026-12-13T12:30:00Z

# Query stale claims and the topologically sorted revalidation queue
go run ./cmd/vestigium stale -file ./memory.json -at 2026-12-13T12:30:00Z

# List all claims evaluated at a later time (e.g., after expiry)
go run ./cmd/vestigium list -file ./memory.json -at 2026-12-14T13:00:00Z
```

### 3. Speculum Capsules, Revocation & Selective Re-Reproduction

Ingest verified `.speculum` capsules or Speculum/Nectere JSON receipts, revoke compromised claims or signing identities, and compute topological selective re-reproduction plans:

```bash
# Ingest a sealed .speculum capsule against a pinned public key (and optional revoker key)
go run ./cmd/vestigium ingest-speculum \
  -file ./memory.json \
  -input ./release.speculum \
  -key ./sealer.pub.json \
  -at 2026-12-20T01:00:00Z

# Or ingest a Speculum / Nectere JSON receipt linked to existing upstream claims
go run ./cmd/vestigium ingest-receipt \
  -file ./memory.json \
  -receipt ./quorum-report.json \
  -deps release/artifact \
  -at 2026-12-20T01:05:00Z

# Revoke a claim, a signing identity, or a signed speculum/revocation/v1 record
go run ./cmd/vestigium revoke \
  -file ./memory.json \
  -identity <signer-id-or-author> \
  -reason "rotated builder key" \
  -ref rev-2026-01 \
  -at 2026-12-20T02:00:00Z

go run ./cmd/vestigium revoke \
  -file ./memory.json \
  -revocation-file ./revocation.json \
  -revoker-key ./revoker.pub.json \
  -at 2026-12-20T02:00:00Z

# Compute the selective topological re-reproduction queue
go run ./cmd/vestigium repro-plan -file ./memory.json -at 2026-12-20T02:00:00Z
```

Exit codes:
- `0`: success
- `1`: validation, domain (cycle, missing reference, duplicate claim), or file I/O error
- `2`: CLI usage or flag parsing error

## Running Verification

```bash
gofmt -l .
go vet ./...
go test -v ./...
go run ./cmd/vestigium demo
```

## Library Usage

```go
g := vestigium.New()
_, err := g.Add(vestigium.ClaimInput{
    ID:             "root-claim",
    EvidenceSHA256: vestigium.DigestString("evidence payload"),
    Author:         "research-agent",
    Confidence:     0.95,
    Expiry:         expiryTime,
}, now)
// Persist atomically and reopen:
_ = vestigium.Save("memory.json", g)
reopened, _ := vestigium.Load("memory.json")
queue, _ := reopened.RevalidationQueue(evalTime)
```

## Current Limits

This is an experimental first milestone focused on deterministic local graph semantics:

- **No cryptographic signatures on claims yet**: `author` is a validated string label and `evidence_sha256` is a content digest, not a signed attestation. Anyone with write access to the JSON file can rewrite claims and snapshots consistently.
- **No evidence blob storage**: `vestigium` records SHA-256 digests and optionally hashes local files (`-evidence-file`), but does not store or content-address the underlying evidence artifacts itself.
- **Single-writer file model**: Atomic rename prevents partial writes, but concurrent multi-process writers can still race last-writer-wins because advisory file locking (`flock`) and optimistic concurrency tokens are not implemented yet.
- **In-memory full-graph serialization**: The entire graph is loaded into memory and rewritten on `Save`, which fits hundreds to low thousands of agent memory claims but is not designed for multi-gigabyte knowledge graphs.
- **No claim deletion or soft-archival**: Claims can be added and revised/revalidated, but tombstoning or garbage-collecting obsolete claims is deferred to a future milestone.
- **No confidence decay curves**: Staleness is binary (`expired` at `now >= expiry` or `upstream_*` invalidation); continuous confidence attenuation across hops is not modeled yet.

## Integration Roadmap (Nexum / Comlink / Nectere)

None of the integrations below are implemented in this milestone; they represent the planned path once the local memory graph format stabilizes:

- **Nexum (`github.com/WillBeebe/nexum/v3`)**: Bind `evidence_sha256` directly to Nexum `ArtifactStore` content digests and signed `WorkReport` / `WitnessReview` envelopes so every claim carries verifiable Ed25519 authorship and independent witness provenance rather than self-asserted `author` strings.
- **Nectere**: Back typed Nectere Blackboard entries (`finding`, `contract`, `hazard`) with a `vestigium` DAG so swarm coordinators can automatically enqueue revalidation tasks whenever an upstream contract is revised or expires across parent and child swarms.
- **Comlink**: Replicate signed claim deltas and invalidation notices across federated Comlink hosts so remote workers receive deterministic staleness propagation without sharing a single local JSON file.

## Ecosystem

Run `go run ./cmd/vestigium demo` to print an example report for [Legatus](https://github.com/WillBeebe/legatus).

The [Catena roadmap](https://github.com/WillBeebe/catena/blob/main/ROADMAP.md) covers signed agreements, encrypted calls with [Comlink](https://github.com/WillBeebe/comlink), and coordinated work with [Nectere](https://github.com/WillBeebe/nectere).

The [Cogitamus research project](https://cogitamus.fyi/) tests whether a frozen listener can use four examples from two teachers to solve new problems. [Cogito](https://cogitamus.fyi/#cogito) is the individual model that chooses one question before selecting a patch.

## Website

The static site for [vestigium.fyi](https://vestigium.fyi) lives in [site/](site/) and has no dependencies. Check it with `go run ./cmd/vestigium-site --check`, or run `go run ./cmd/vestigium-site` and serve `site/dist`. To deploy, set the Vercel root directory to `site`.
