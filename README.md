# TrueOpen Wire

Wire definitions, signing domains, framings and cross-language fixtures for
TrueOpen Node, Builder, Cortex and SDK.

## Scope

This repository owns the language-neutral wire definitions under `proto/`:

- `shared.v1`: common amounts, evidence, model profiles, payloads,
  pagination, and every enum or message more than one domain reads. It is a
  descriptor import leaf and imports no other package this repository owns.
- `hub.v1`: Hub messages, queries, events, parameters, and state schemas.
- `task.v1`: Task messages, queries, events, parameters, and state schemas.
  It has no direct or transitive proto import of `hub.v1`.
- `nexus.v1`: authenticated direct dispatch streams and user ingress.
  NATS and the BusEnvelope transport are retired.

Generated Node Go sources, Node OpenAPI assembly, Keeper validation, and service
implementations remain in their consumer repositories.

## Validation

The repository pins Buf `v1.71.0` in CI.

```sh
go run github.com/bufbuild/buf/cmd/buf@v1.71.0 lint
go run github.com/bufbuild/buf/cmd/buf@v1.71.0 build -o build/wire.binpb
```

Pull requests are checked for breaking changes against `main`. See
[CONTRIBUTING.md](CONTRIBUTING.md) and [VERSIONING.md](VERSIONING.md).

## Compatibility Assets

- `registry/v1`: canonical framing and domain registry bootstrap snapshots.
- `testdata/v1`: language-neutral positive, tamper, replay, and hash vectors.
- `schemas`: machine-readable manifests and registry schemas.
- `gen`: pinned TypeScript and OpenAPI compatibility generation profiles.
- [Registered session keys](docs/SESSION_KEYS_V1.md): authorization
  schema, admission rules, request authentication and consumer impact.
- [Model support relay](docs/MODEL_SUPPORT_RELAY.md): Cortex confirmation
  submission, Builder batching and chain-confirmed renewal.
- [Node inventory report](docs/NODE_INVENTORY_REPORT.md): Cortex-signed,
  display-only GPU inventory stored and served by Builders.
- [Display-only input token counts](docs/TOKEN_USAGE_V1.md): receipt-derived
  usage, unavailable values and the shared Go derivation.
- [Diffusion step sampling](docs/ANCHOR_DIFFUSION_STEP_SAMPLING_V1.md): image
  and video generation profiles, orders priced in work units, whole-file
  delivery and anchor commitment schema version 3.
- [Speech generation](docs/ANCHOR_SPEECH_GENERATION_V1.md): text-to-speech
  profiles under the same audit; phoneme input, input length tiers and
  canonical WAV delivery.
- `release`: release manifest policy. A release is cut by pushing a `v*` tag;
  see [release/README.md](release/README.md) and [VERSIONING.md](VERSIONING.md).

`source_repository` and `source_commit` in `registry/v1/domains.json`,
`registry/v1/framing.json` and `testdata/v1/manifest.json` record bootstrap
provenance only. `source_commit` names a commit of `source_repository`
(TrueOpen/node), not of this repository, and pins the rows and files that were
copied from it unchanged: registry rows without an `origin`, and fixtures with
`origin: node`. That commit is not reachable in the public history of
`source_repository`, so it cannot be used to fetch or diff anything; tooling
checks only its form and that the two registries agree on it. Everything this
repository authored or changed since carries its own provenance (an `origin`
with a review link, or `origin: wire` with a `contract_section`), and what a
consumer verifies is the release: the release manifest names every registry and
fixture file by size and SHA-256.

See [Canonical Encoding V1](docs/CANONICAL_ENCODING_V1.md) for the current
implemented framing boundary. Entries marked unregistered or divergent remain
non-frozen until reviewed.

The current Phase 1 candidate and consumer acceptance boundaries are described in
[docs/PHASE1_CONTRACT.md](docs/PHASE1_CONTRACT.md).
