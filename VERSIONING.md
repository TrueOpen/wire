# Versioning

Wire releases use semantic version tags.

- `v0.x.y`: bootstrap releases. Breaking changes require explicit review and a
  coordinated update plan for every consumer.
- `v1.x.y`: stable V1 wire. Backward-incompatible changes require a new major
  version or a new protobuf package version.

Every release publishes an immutable `wire.binpb` descriptor image. Consumers
must pin an exact tag or descriptor digest; they must not track `main`. A
consumer may pin a candidate commit on a local branch to verify a release before
it is tagged, but never merges that pin. A published tag is never moved.

The first release should remain `v0.x` until Node, Builder, Cortex, and SDK all
build successfully from the same descriptor and one complete localnet workflow
has passed.

## Before genesis

Until the network's genesis, compatibility with earlier bootstrap releases is
not a goal. A domain's preimage may therefore be revised in place, within the
same domain generation, without introducing a new generation. Every such
revision must be stated in the CHANGELOG entry of the release that makes it,
naming each revised domain; digests computed for those domains under earlier
releases are superseded, and every implementation must move to that release.

After genesis the generation rule applies strictly: any change to a domain's
preimage requires a new domain generation.

## Coordinated Go consumer pins (`dispatch` V2 domain bumps)

Whenever `wire/dispatch` changes a cryptographic preimage, KDF info prefix, or
deterministic draw rule, the domain tag is bumped to a new generation and all
Go consumers (`node`, `nexus`, `cortex`) must advance their `go.mod` pseudo-version
pin in lockstep:

- `TRUEOPEN_KC_AEAD_KEY_V2` / `TRUEOPEN_KC_AEAD_NONCE_V2`: supersedes legacy V1
  KC-AEAD key/nonce derivation by binding `segmentDigest` into HKDF info.
- `TRUEOPEN_DLEQ_FAULT_V2`: supersedes `TRUEOPEN_DLEQ_V1` by binding the
  `secp256k1` generator `G`, `segmentDigest`, and `partyIdx` into the 255-bit
  Fiat-Shamir challenge.
- `TRUEOPEN_CAS_AUTH_V2`: adds chain, target host, HTTP method/path, and
  33-byte recipient public key binding alongside `TRUEOPEN_CAS_AUTH_V1`.
- `DrawJointFiveParty`: enforces disjoint `{P1, P2}` and `{V1, V2, V3}` slots
  under `TRUEOPEN_JOINT_FIVE_PARTY_DRAW_V1`; consumers upgrading `wire` must
  upgrade together before enabling ADR-0047 on-chain message gates.
