#!/usr/bin/env python3
"""Generate deterministic MACAW v0.1 conformance test vectors.

Uses TEST-ONLY Ed25519 seeds and domain-separated RFC 8785-style JCS
canonicalization so Go, Python, Rust, and TS implementations can verify
identical signatures and digests.
"""

from __future__ import annotations

import base64
import hashlib
import json
from pathlib import Path
from typing import Any

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

ROOT = Path(__file__).resolve().parent.parent
OUT = ROOT / "conformance" / "v0.1"
KEYS_DIR = OUT / "keys"
VALID_DIR = OUT / "vectors" / "valid"
INVALID_DIR = OUT / "vectors" / "invalid"


def b64url_encode(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def jcs_canonicalize(obj: Any) -> bytes:
    """RFC 8785-compatible canonical JSON serializer for MACAW v0.1 vectors.

    Handles standard JSON types (dict, list, str, int, float, bool, None)
    using UTF-8, sorted keys, compact separators, and no ASCII escaping.
    Note: Cross-language float formatting outside simple values should be
    checked against full RFC 8785 test suites.
    """
    return json.dumps(
        obj,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
        allow_nan=False,
    ).encode("utf-8")


def sha256_prefixed(data: bytes) -> str:
    return f"sha256:{hashlib.sha256(data).hexdigest()}"


def derive_keypair(label: str) -> dict[str, Any]:
    seed = hashlib.sha256(f"macaw:test-only-seed:v0.1:{label}".encode("utf-8")).digest()
    priv = Ed25519PrivateKey.from_private_bytes(seed)
    pub_raw = priv.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)
    return {
        "label": label,
        "seed_b64url": b64url_encode(seed),
        "public_key_b64url": b64url_encode(pub_raw),
        "key_id": sha256_prefixed(pub_raw),
        "_priv": priv,
    }


def sign_object(domain: str, obj: dict[str, Any], key_info: dict[str, Any]) -> dict[str, Any]:
    unsigned = {k: v for k, v in obj.items() if k != "signature"}
    signing_input = f"{domain}\n".encode("utf-8") + jcs_canonicalize(unsigned)
    sig = key_info["_priv"].sign(signing_input)
    signed = dict(unsigned)
    signed["signature"] = {
        "alg": "ed25519",
        "key_id": key_info["key_id"],
        "value": b64url_encode(sig),
    }
    return signed


def write_json(path: Path, data: Any) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(data, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")


def main() -> None:
    KEYS_DIR.mkdir(parents=True, exist_ok=True)
    VALID_DIR.mkdir(parents=True, exist_ok=True)
    INVALID_DIR.mkdir(parents=True, exist_ok=True)

    owner = derive_keypair("owner.local/alice")
    dev_inst = derive_keypair("inst_dev001")
    res_inst = derive_keypair("inst_res001")

    public_key_bundle = {
        "warning": "TEST-ONLY deterministic Ed25519 fixtures. Never use in production.",
        "keys": {
            k["label"]: {
                "seed_b64url": k["seed_b64url"],
                "public_key_b64url": k["public_key_b64url"],
                "key_id": k["key_id"],
            }
            for k in (owner, dev_inst, res_inst)
        },
    }
    write_json(KEYS_DIR / "test_keys.json", public_key_bundle)

    # 1. Delegation Certificates
    deleg_dev = sign_object(
        "macaw:delegation:v0.1",
        {
            "cert_type": "macaw.delegation",
            "version": "0.1",
            "cert_id": "cert_dev_001",
            "owner_id": "owner.local/alice",
            "owner_key_id": owner["key_id"],
            "agent_id": "agent.local/developer",
            "instance_id": "inst_dev001",
            "instance_public_key": dev_inst["public_key_b64url"],
            "instance_key_id": dev_inst["key_id"],
            "issued_at": "2026-12-01T00:00:00Z",
            "expires_at": "2027-12-01T00:00:00Z",
            "allowed_scopes": [
                "message.send",
                "message.receive",
                "context.read",
                "context.write",
                "task.delegate",
                "task.integrate",
                "agent.register",
            ],
            "supersedes_key_id": None,
        },
        owner,
    )
    deleg_res = sign_object(
        "macaw:delegation:v0.1",
        {
            "cert_type": "macaw.delegation",
            "version": "0.1",
            "cert_id": "cert_res_001",
            "owner_id": "owner.local/alice",
            "owner_key_id": owner["key_id"],
            "agent_id": "agent.local/researcher",
            "instance_id": "inst_res001",
            "instance_public_key": res_inst["public_key_b64url"],
            "instance_key_id": res_inst["key_id"],
            "issued_at": "2026-12-01T00:00:00Z",
            "expires_at": "2027-12-01T00:00:00Z",
            "allowed_scopes": [
                "message.send",
                "message.receive",
                "context.read",
                "context.write",
                "knowledge.publish",
                "task.receive",
                "agent.register",
            ],
            "supersedes_key_id": None,
        },
        owner,
    )
    write_json(VALID_DIR / "delegation_developer.json", deleg_dev)
    write_json(VALID_DIR / "delegation_researcher.json", deleg_res)

    # 2. Agent Card
    agent_card_res = sign_object(
        "macaw:agent-card:v0.1",
        {
            "card_type": "macaw.agent-card",
            "version": "0.1",
            "agent_id": "agent.local/researcher",
            "owner_id": "owner.local/alice",
            "display_name": "Research Agent",
            "description": "Performs web research, document analysis, and technical summarization.",
            "capabilities": ["web_research", "document_analysis", "summarization"],
            "protocol_versions": ["0.1"],
            "transports": ["http", "websocket"],
            "endpoints": [
                {"transport": "http", "uri": "http://127.0.0.1:7701/macaw/v0.1/messages"},
                {"transport": "websocket", "uri": "ws://127.0.0.1:7701/macaw/v0.1/ws"},
            ],
            "status": "available",
            "visibility": "org",
            "ttl_seconds": 60,
            "updated_at": "2026-12-30T07:00:00Z",
        },
        owner,
    )
    write_json(VALID_DIR / "agent_card_researcher.json", agent_card_res)

    # 3. Capability Tokens (root + attenuated child)
    cap_root = sign_object(
        "macaw:capability:v0.1",
        {
            "token_type": "macaw.capability",
            "version": "0.1",
            "token_id": "cap_root_001",
            "issuer_agent": "agent.local/developer",
            "issuer_key_id": dev_inst["key_id"],
            "subject_agent": "agent.local/researcher",
            "project_id": "project_veyro",
            "permissions": [
                "context.read",
                "message.send",
                "task.receive",
                "knowledge.publish",
            ],
            "resources": ["context:project_veyro/*", "task:project_veyro/*"],
            "issued_at": "2026-12-30T00:00:00Z",
            "expires_at": "2027-01-30T00:00:00Z",
            "parent_token_id": None,
            "delegatable": True,
        },
        dev_inst,
    )
    cap_child = sign_object(
        "macaw:capability:v0.1",
        {
            "token_type": "macaw.capability",
            "version": "0.1",
            "token_id": "cap_child_001",
            "issuer_agent": "agent.local/researcher",
            "issuer_key_id": res_inst["key_id"],
            "subject_agent": "agent.local/developer",
            "project_id": "project_veyro",
            "permissions": ["context.read", "message.send"],
            "resources": ["context:project_veyro/docs/*"],
            "issued_at": "2026-12-30T01:00:00Z",
            "expires_at": "2027-01-10T00:00:00Z",
            "parent_token_id": "cap_root_001",
            "delegatable": False,
        },
        res_inst,
    )
    write_json(VALID_DIR / "capability_root.json", cap_root)
    write_json(VALID_DIR / "capability_attenuated.json", cap_child)

    # 4. Handshake hello & accept
    nonce_a = b64url_encode(hashlib.sha256(b"macaw:test-nonce-a").digest())
    nonce_b = b64url_encode(hashlib.sha256(b"macaw:test-nonce-b").digest())
    sig_over_nonce_a = b64url_encode(
        res_inst["_priv"].sign(f"macaw:handshake-nonce:v0.1\n{nonce_a}".encode("utf-8"))
    )

    hs_hello = sign_object(
        "macaw:envelope:v0.1",
        {
            "protocol": "macaw",
            "version": "0.1",
            "message_id": "msg_hs_001",
            "idempotency_key": "idem_hs_001",
            "type": "handshake.hello",
            "sender": "agent.local/developer",
            "sender_instance": "inst_dev001",
            "recipient": "agent.local/researcher",
            "conversation_id": "conv_hs_001",
            "project_id": None,
            "timestamp": "2026-12-30T07:00:00Z",
            "expires_at": "2026-12-30T07:05:00Z",
            "reply_to": None,
            "payload": {
                "phase": "hello",
                "supported_versions": ["0.1"],
                "encodings": ["json"],
                "transports": ["websocket", "http"],
                "features": ["sig.ed25519", "sync.hlc", "tasks.contracts"],
                "nonce": nonce_a,
                "delegation_cert": deleg_dev,
                "max_frame_bytes": 1048576,
            },
        },
        dev_inst,
    )
    hs_accept = sign_object(
        "macaw:envelope:v0.1",
        {
            "protocol": "macaw",
            "version": "0.1",
            "message_id": "msg_hs_002",
            "idempotency_key": "idem_hs_002",
            "type": "handshake.accept",
            "sender": "agent.local/researcher",
            "sender_instance": "inst_res001",
            "recipient": "agent.local/developer",
            "conversation_id": "conv_hs_001",
            "project_id": None,
            "timestamp": "2026-12-30T07:00:01Z",
            "expires_at": "2026-12-30T07:05:00Z",
            "reply_to": "msg_hs_001",
            "payload": {
                "phase": "accept",
                "selected_version": "0.1",
                "selected_encoding": "json",
                "features": ["sig.ed25519", "sync.hlc", "tasks.contracts"],
                "nonce": nonce_b,
                "peer_nonce": nonce_a,
                "peer_nonce_signature": {
                    "alg": "ed25519",
                    "key_id": res_inst["key_id"],
                    "value": sig_over_nonce_a,
                },
                "delegation_cert": deleg_res,
                "max_frame_bytes": 1048576,
            },
        },
        res_inst,
    )
    write_json(VALID_DIR / "handshake_hello.json", hs_hello)
    write_json(VALID_DIR / "handshake_accept.json", hs_accept)

    # 5. Task Lifecycle Envelopes (request -> update -> complete)
    task_req = sign_object(
        "macaw:envelope:v0.1",
        {
            "protocol": "macaw",
            "version": "0.1",
            "message_id": "msg_task_001",
            "idempotency_key": "idem_task_001",
            "type": "task.request",
            "sender": "agent.local/developer",
            "sender_instance": "inst_dev001",
            "recipient": "agent.local/researcher",
            "conversation_id": "conv_veyro_001",
            "correlation_id": "corr_task_001",
            "project_id": "project_veyro",
            "timestamp": "2026-12-30T07:10:00Z",
            "expires_at": "2026-12-31T07:10:00Z",
            "reply_to": None,
            "hlc": {"wall_ms": 1798614600000, "logical": 0, "node_id": "inst_dev001"},
            "capability_token_ref": "cap_root_001",
            "payload": {
                "contract": {
                    "contract_id": "task_db_eval_001",
                    "project_id": "project_veyro",
                    "objective": "Compare embedded storage engines for standalone MACAW runtime.",
                    "requester_agent": "agent.local/developer",
                    "assigned_agent": "agent.local/researcher",
                    "requirements": [
                        "Evaluate SQLite (WAL mode) vs BadgerDB vs bbolt",
                        "Document Go driver maturity and crash recovery semantics",
                    ],
                    "constraints": ["Zero external daemon required for standalone mode"],
                    "context_refs": ["ctx_veyro_arch"],
                    "workspace_ref": {
                        "workspace_id": "ws_research_01",
                        "vcs_type": "git",
                        "repo": "nychie/macaw",
                        "branch": "research/storage-eval",
                        "base_commit": "0123456789abcdef",
                    },
                    "allowed_paths": ["docs/research/storage-*.md"],
                    "allowed_resources": ["context:project_veyro/*"],
                    "dependencies": [],
                    "deliverables": [
                        {
                            "deliverable_id": "deliv_storage_report",
                            "name": "Embedded Storage Comparison Report",
                            "kind": "document",
                            "path": "docs/research/storage-eval.md",
                        }
                    ],
                    "completion_conditions": [
                        "Comparison matrix covers latency, concurrency, binary size, and licensing",
                        "Recommendation includes fallback migration path to PostgreSQL",
                    ],
                    "deadline": "2027-01-02T00:00:00Z",
                },
                "note": "Start with SQLite WAL benchmarks referenced in ctx_veyro_arch.",
            },
        },
        dev_inst,
    )
    task_req_hash = sha256_prefixed(jcs_canonicalize({k: v for k, v in task_req.items() if k != "signature"}))

    task_upd = sign_object(
        "macaw:envelope:v0.1",
        {
            "protocol": "macaw",
            "version": "0.1",
            "message_id": "msg_task_002",
            "idempotency_key": "idem_task_002",
            "type": "task.update",
            "sender": "agent.local/researcher",
            "sender_instance": "inst_res001",
            "recipient": "agent.local/developer",
            "conversation_id": "conv_veyro_001",
            "correlation_id": "corr_task_001",
            "project_id": "project_veyro",
            "timestamp": "2026-12-30T07:12:00Z",
            "reply_to": "msg_task_001",
            "hlc": {"wall_ms": 1798614720000, "logical": 0, "node_id": "inst_res001"},
            "payload": {
                "contract_id": "task_db_eval_001",
                "from_state": "PROPOSED",
                "to_state": "ACCEPTED",
                "progress_pct": 0,
                "summary": "Contract reviewed and accepted. Starting evaluation.",
                "prev_event_hash": task_req_hash,
            },
        },
        res_inst,
    )
    task_upd_hash = sha256_prefixed(jcs_canonicalize({k: v for k, v in task_upd.items() if k != "signature"}))

    report_content = "# Storage Eval\nRecommend SQLite (WAL) for standalone, PostgreSQL for multi-node hubs.\n"
    report_hash = sha256_prefixed(report_content.encode("utf-8"))

    task_complete = sign_object(
        "macaw:envelope:v0.1",
        {
            "protocol": "macaw",
            "version": "0.1",
            "message_id": "msg_task_003",
            "idempotency_key": "idem_task_003",
            "type": "task.complete",
            "sender": "agent.local/researcher",
            "sender_instance": "inst_res001",
            "recipient": "agent.local/developer",
            "conversation_id": "conv_veyro_001",
            "correlation_id": "corr_task_001",
            "project_id": "project_veyro",
            "timestamp": "2026-12-30T07:45:00Z",
            "reply_to": "msg_task_001",
            "hlc": {"wall_ms": 1798616700000, "logical": 0, "node_id": "inst_res001"},
            "payload": {
                "contract_id": "task_db_eval_001",
                "status": "COMPLETED",
                "summary": "Completed storage comparison; recommend SQLite WAL for standalone mode with PostgreSQL migration adapter.",
                "deliverables": [
                    {
                        "deliverable_id": "deliv_storage_report",
                        "name": "Embedded Storage Comparison Report",
                        "kind": "document",
                        "path": "docs/research/storage-eval.md",
                        "content_hash": report_hash,
                    }
                ],
                "verification_notes": "All completion conditions met.",
                "prev_event_hash": task_upd_hash,
            },
        },
        res_inst,
    )
    write_json(VALID_DIR / "task_request.json", task_req)
    write_json(VALID_DIR / "task_update_accepted.json", task_upd)
    write_json(VALID_DIR / "task_complete.json", task_complete)

    # 6. Context Sync (delta)
    record_body = {"decision": "SQLite WAL default for standalone", "fallback": "PostgreSQL"}
    context_sync = sign_object(
        "macaw:envelope:v0.1",
        {
            "protocol": "macaw",
            "version": "0.1",
            "message_id": "msg_ctx_001",
            "idempotency_key": "idem_ctx_001",
            "type": "context.sync",
            "sender": "agent.local/researcher",
            "sender_instance": "inst_res001",
            "recipient": "team:veyro_core",
            "conversation_id": "conv_veyro_001",
            "project_id": "project_veyro",
            "timestamp": "2026-12-30T07:46:00Z",
            "reply_to": None,
            "hlc": {"wall_ms": 1798616760000, "logical": 0, "node_id": "inst_res001"},
            "payload": {
                "space_id": "ctx_veyro_arch",
                "sync_mode": "delta",
                "since_cursor": "cur_000001",
                "cursor": "cur_000002",
                "has_more": False,
                "records": [
                    {
                        "record_id": "rec_db_001",
                        "space_id": "ctx_veyro_arch",
                        "key": "arch/storage-engine",
                        "version": 1,
                        "prev_hashes": [],
                        "op": "put",
                        "content": record_body,
                        "content_hash": sha256_prefixed(jcs_canonicalize(record_body)),
                        "conflict_policy": "human_mediated",
                        "merge_strategy": "manual",
                        "retention": "project",
                        "source_agent": "agent.local/researcher",
                        "source_instance": "inst_res001",
                        "hlc": {"wall_ms": 1798616760000, "logical": 0, "node_id": "inst_res001"},
                        "timestamp": "2026-12-30T07:46:00Z",
                    }
                ],
            },
        },
        res_inst,
    )
    write_json(VALID_DIR / "context_sync_delta.json", context_sync)

    # 7. Ordinary message & agent.discover
    simple_msg = sign_object(
        "macaw:envelope:v0.1",
        {
            "protocol": "macaw",
            "version": "0.1",
            "message_id": "msg_chat_001",
            "idempotency_key": "idem_chat_001",
            "type": "message",
            "sender": "agent.local/researcher",
            "sender_instance": "inst_res001",
            "recipient": "agent.local/developer",
            "conversation_id": "conv_veyro_001",
            "project_id": "project_veyro",
            "timestamp": "2026-12-30T07:47:00Z",
            "reply_to": "msg_task_001",
            "payload": {
                "content": "Storage evaluation completed and synced to ctx_veyro_arch.",
                "content_type": "text/markdown",
                "context_refs": ["ctx_veyro_arch"],
            },
        },
        res_inst,
    )
    discover_msg = sign_object(
        "macaw:envelope:v0.1",
        {
            "protocol": "macaw",
            "version": "0.1",
            "message_id": "msg_disc_001",
            "idempotency_key": "idem_disc_001",
            "type": "agent.discover",
            "sender": "agent.local/developer",
            "sender_instance": "inst_dev001",
            "recipient": "topic:registry",
            "conversation_id": "conv_disc_001",
            "timestamp": "2026-12-30T07:05:00Z",
            "reply_to": None,
            "payload": {
                "op": "query",
                "query": {
                    "capabilities_all": ["document_analysis"],
                    "protocol_version": "0.1",
                    "status": "available",
                    "limit": 20,
                },
            },
        },
        dev_inst,
    )
    write_json(VALID_DIR / "message_simple.json", simple_msg)
    write_json(VALID_DIR / "agent_discover_query.json", discover_msg)

    # 8. Work Graph node
    wg_node = {
        "node_id": "wg_task_db_eval_001",
        "node_type": "task",
        "project_id": "project_veyro",
        "label": "Compare embedded storage engines",
        "status": "COMPLETED",
        "ref_id": "task_db_eval_001",
        "metadata": {"contract_id": "task_db_eval_001"},
        "edges": [
            {"edge_type": "assigned_to", "target_node_id": "wg_agent_researcher"},
            {"edge_type": "references", "target_node_id": "wg_ctx_veyro_arch"},
            {"edge_type": "produces", "target_node_id": "wg_deliv_storage_report"},
        ],
    }
    write_json(VALID_DIR / "work_graph_task.json", wg_node)

    # 9. JCS canonicalization golden vector
    jcs_sample = {"z": 1, "a": {"c": True, "b": None}, "m": [3, 2, 1], "label": "MACAW-α"}
    jcs_bytes = jcs_canonicalize(jcs_sample)
    write_json(
        VALID_DIR / "jcs_canonicalization.json",
        {
            "input": jcs_sample,
            "canonical_utf8": jcs_bytes.decode("utf-8"),
            "sha256": sha256_prefixed(jcs_bytes),
        },
    )

    # 10. HLC ordering test cases
    write_json(
        VALID_DIR / "hlc_ordering.json",
        {
            "cases": [
                {
                    "a": {"wall_ms": 1000, "logical": 0, "node_id": "inst_a"},
                    "b": {"wall_ms": 1001, "logical": 0, "node_id": "inst_a"},
                    "expected_cmp": -1,
                },
                {
                    "a": {"wall_ms": 1000, "logical": 2, "node_id": "inst_a"},
                    "b": {"wall_ms": 1000, "logical": 1, "node_id": "inst_z"},
                    "expected_cmp": 1,
                },
                {
                    "a": {"wall_ms": 1000, "logical": 1, "node_id": "inst_a"},
                    "b": {"wall_ms": 1000, "logical": 1, "node_id": "inst_b"},
                    "expected_cmp": -1,
                },
                {
                    "a": {"wall_ms": 1000, "logical": 1, "node_id": "inst_a"},
                    "b": {"wall_ms": 1000, "logical": 1, "node_id": "inst_a"},
                    "expected_cmp": 0,
                },
            ]
        },
    )

    # --- INVALID VECTORS ---
    tampered = json.loads(json.dumps(simple_msg))
    tampered["payload"]["content"] = "TAMPERED payload after signing."
    write_json(
        INVALID_DIR / "tampered_envelope.json",
        {"expected_error": "SIGNATURE_INVALID", "document": tampered},
    )

    escalated_cap = sign_object(
        "macaw:capability:v0.1",
        {
            "token_type": "macaw.capability",
            "version": "0.1",
            "token_id": "cap_bad_001",
            "issuer_agent": "agent.local/researcher",
            "issuer_key_id": res_inst["key_id"],
            "subject_agent": "agent.local/developer",
            "project_id": "project_veyro",
            "permissions": ["context.read", "project.admin"],
            "resources": ["context:project_veyro/*"],
            "issued_at": "2026-12-30T01:00:00Z",
            "expires_at": "2027-01-10T00:00:00Z",
            "parent_token_id": "cap_root_001",
            "delegatable": False,
        },
        res_inst,
    )
    write_json(
        INVALID_DIR / "escalated_capability.json",
        {"expected_error": "PERMISSION_DENIED", "parent_token": "cap_root_001", "document": escalated_cap},
    )

    invalid_transition = sign_object(
        "macaw:envelope:v0.1",
        {
            "protocol": "macaw",
            "version": "0.1",
            "message_id": "msg_task_bad_001",
            "idempotency_key": "idem_task_bad_001",
            "type": "task.update",
            "sender": "agent.local/developer",
            "sender_instance": "inst_dev001",
            "recipient": "agent.local/researcher",
            "conversation_id": "conv_veyro_001",
            "project_id": "project_veyro",
            "timestamp": "2026-12-30T08:00:00Z",
            "payload": {
                "contract_id": "task_db_eval_001",
                "from_state": "INTEGRATED",
                "to_state": "IN_PROGRESS",
                "summary": "Illegal reopen from terminal state INTEGRATED.",
            },
        },
        dev_inst,
    )
    write_json(
        INVALID_DIR / "invalid_task_transition.json",
        {"expected_error": "INVALID_TRANSITION", "document": invalid_transition},
    )

    expired_cert = sign_object(
        "macaw:delegation:v0.1",
        {
            "cert_type": "macaw.delegation",
            "version": "0.1",
            "cert_id": "cert_expired_001",
            "owner_id": "owner.local/alice",
            "owner_key_id": owner["key_id"],
            "agent_id": "agent.local/developer",
            "instance_id": "inst_dev001",
            "instance_public_key": dev_inst["public_key_b64url"],
            "instance_key_id": dev_inst["key_id"],
            "issued_at": "2025-01-01T00:00:00Z",
            "expires_at": "2025-12-31T00:00:00Z",
            "allowed_scopes": ["message.send"],
            "supersedes_key_id": None,
        },
        owner,
    )
    write_json(
        INVALID_DIR / "expired_delegation_cert.json",
        {"expected_error": "IDENTITY_INVALID", "reference_time": "2026-12-30T07:00:00Z", "document": expired_cert},
    )

    write_json(
        INVALID_DIR / "bad_schema_envelope.json",
        {
            "expected_error": "SCHEMA_INVALID",
            "document": {
                "protocol": "macaw",
                "version": "9.9",
                "type": "message",
                "payload": {},
            },
        },
    )

    print(f"Generated MACAW v0.1 conformance vectors under {OUT}")


if __name__ == "__main__":
    main()
