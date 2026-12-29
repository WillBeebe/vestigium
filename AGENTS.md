# AGENTS.md — `vestigium`

Vestigium (`github.com/WillBeebe/vestigium`) provides evidence-dependency tracing and selective upstream-first rechecks in Go (`vestigium.fyi`).

## Language & Tooling Policy (Go + Fari Only — No New Python)

- **Zero new Python:** Never create new `.py` files or inline `python3` blocks in scripts, site builders, CI workflows, Makefiles, validation helpers, or tests.
- **Default to Go + Fari:**
  - Keep dependency graph tracing, Speculum receipt verification, storage locking, and CLIs (`cmd/vestigium`, `cmd/vestigium-site`) in Go 1.26+.
  - Express new policy/decision rules in `.fari` where supported.
- The website lives in `WillBeebe/catena-docs` under `sites/vestigium/`; `cmd/vestigium-site` here only validates agent reports.

## Build & Verification

```sh
go vet -mod=readonly ./...
go test -mod=readonly -race -count=1 ./...
go run -mod=readonly ./cmd/vestigium demo
```
