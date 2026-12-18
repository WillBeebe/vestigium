# Try Vestigium locally

Keep a graph of claims and their evidence. When evidence changes or expires, mark the dependents stale and queue the rechecks upstream first.

- Source: https://github.com/WillBeebe/vestigium
- Website: https://vestigium.fyi/
- Collection: https://catena.fyi (Catena, infrastructure for verifiable multi-agent cooperation)
- [Cogitamus research](https://cogitamus.fyi/) explores how two teachers can help a frozen listener solve new problems. [Cogito](https://cogitamus.fyi/#cogito) is the individual model that chooses what to ask.

## Get Vestigium

Use Git and Go 1.26 or newer. Vestigium uses only the standard library.

```sh
git clone https://github.com/WillBeebe/vestigium.git
cd vestigium
```

## Run the demo

The demo persists and reopens a graph, revises `src-api-spec` and shows two dependents going stale while an unrelated claim stays fresh.

```sh
go run ./cmd/vestigium demo
```

## Revise a claim

With `api-spec`, `auth-policy` and `deploy-gate` added to `memory.json`, revise the claim at the top and list what went stale.

This step needs three claims in memory.json. Add them first: https://github.com/WillBeebe/vestigium#2-managing-your-own-graph-file

```sh
go run ./cmd/vestigium revise \
  -file ./memory.json \
  -id api-spec \
  -statement "Admin API now requires mTLS" \
  -sha256 e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855 \
  -at 2026-12-13T12:30:00Z
go run ./cmd/vestigium stale -file ./memory.json -at 2026-12-13T12:30:00Z
```

## Limits

Vestigium records digests and dependencies. Claims are not signed in this milestone, so verify evidence separately before relying on a conclusion.
