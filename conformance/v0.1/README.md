# MACAW `v0.1` Conformance Test Vectors

This directory contains **deterministic, TEST-ONLY** fixtures for verifying interoperability across independent MACAW implementations (Go, Python, Rust, TypeScript, etc.).

> **Security notice:** Keys under `keys/` are derived from fixed public seeds solely for conformance testing. **NEVER** use them in production or real agent networks.

## Fixture Contents

- `keys/test_keys.json` — Deterministic Ed25519 seeds, raw public keys (base64url), and `sha256:` `key_id` thumbprints for `owner.local/alice`, `agent.local/developer` (`inst_dev001`), and `agent.local/researcher` (`inst_res001`).
- `vectors/valid/` — Valid signed objects covering:
  - Delegation certificates (`delegation_developer.json`, `delegation_researcher.json`)
  - Signed Agent Card (`agent_card_researcher.json`)
  - Capability token root + attenuated child (`capability_root.json`, `capability_attenuated.json`)
  - Handshake `hello` and `accept` (`handshake_hello.json`, `handshake_accept.json`)
  - Envelopes across `task.request`, `task.update`, `task.complete`, `context.sync`, `message`, `agent.discover`
  - Work Graph node (`work_graph_task.json`)
  - Canonicalization (JCS) golden bytes + SHA-256 digest (`jcs_canonicalization.json`)
  - HLC ordering test cases (`hlc_ordering.json`)
- `vectors/invalid/` — Negative vectors that a compliant verifier **MUST** reject:
  - `tampered_envelope.json` (`SIGNATURE_INVALID`)
  - `escalated_capability.json` (`PERMISSION_DENIED` — child widens parent permissions)
  - `invalid_task_transition.json` (`INVALID_TRANSITION` — `INTEGRATED` → `IN_PROGRESS`)
  - `expired_delegation_cert.json` (`IDENTITY_INVALID`)
  - `bad_schema_envelope.json` (`SCHEMA_INVALID` — missing required fields / wrong version)

## Running

```bash
python3 tests/generate_vectors.py   # regenerate deterministic vectors
python3 tests/verify_conformance.py # validate all schemas, signatures, chains & negative tests
```
