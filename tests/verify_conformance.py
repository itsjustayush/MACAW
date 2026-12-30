#!/usr/bin/env python3
"""Verify MACAW v0.1 JSON Schemas, canonicalization, Ed25519 signatures,
delegation certs, capability attenuation, HLC ordering, task state machine,
and negative conformance vectors.

Runs with Python standard library + `cryptography` (already installed in env).
"""

from __future__ import annotations

import base64
import hashlib
import json
import re
import sys
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

ROOT = Path(__file__).resolve().parent.parent
SCHEMA_DIR = ROOT / "schemas" / "v0.1"
CONF_DIR = ROOT / "conformance" / "v0.1"
VALID_DIR = CONF_DIR / "vectors" / "valid"
INVALID_DIR = CONF_DIR / "vectors" / "invalid"
REF_NOW = datetime(2026, 12, 30, 7, 30, 0, tzinfo=timezone.utc)

ALLOWED_TRANSITIONS = {
    "PROPOSED": {"REVIEWED", "ACCEPTED", "REJECTED", "CANCELLED"},
    "REVIEWED": {"ACCEPTED", "REJECTED", "CANCELLED"},
    "ACCEPTED": {"IN_PROGRESS", "BLOCKED", "CANCELLED"},
    "IN_PROGRESS": {"BLOCKED", "COMPLETED", "CANCELLED"},
    "BLOCKED": {"IN_PROGRESS", "CANCELLED"},
    "COMPLETED": {"INTEGRATED", "IN_PROGRESS", "CANCELLED"},
    "INTEGRATED": set(),
    "REJECTED": set(),
    "CANCELLED": set(),
}

PAYLOAD_SCHEMA_MAP = {
    "handshake.hello": "payloads/handshake.schema.json",
    "handshake.accept": "payloads/handshake.schema.json",
    "handshake.reject": "payloads/handshake.schema.json",
    "message": "payloads/message.schema.json",
    "request": "payloads/request.schema.json",
    "response": "payloads/response.schema.json",
    "error": "payloads/error.schema.json",
    "task.request": "payloads/task.request.schema.json",
    "task.update": "payloads/task.update.schema.json",
    "task.complete": "payloads/task.complete.schema.json",
    "context.sync": "payloads/context.sync.schema.json",
    "state.update": "payloads/state.update.schema.json",
    "event.publish": "payloads/event.publish.schema.json",
    "agent.discover": "payloads/agent.discover.schema.json",
}


def b64url_decode(s: str) -> bytes:
    pad = "=" * ((4 - len(s) % 4) % 4)
    return base64.urlsafe_b64decode(s + pad)


def jcs_canonicalize(obj: Any) -> bytes:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False, allow_nan=False).encode("utf-8")


def sha256_prefixed(data: bytes) -> str:
    return f"sha256:{hashlib.sha256(data).hexdigest()}"


def parse_utc(ts: str) -> datetime:
    return datetime.fromisoformat(ts.replace("Z", "+00:00"))


def hlc_cmp(a: dict[str, Any], b: dict[str, Any]) -> int:
    ta = (a["wall_ms"], a["logical"], a["node_id"])
    tb = (b["wall_ms"], b["logical"], b["node_id"])
    return (ta > tb) - (ta < tb)


class SchemaValidator:
    """Minimal JSON Schema Draft 2020-12 validator covering keywords used in MACAW v0.1."""

    def __init__(self, base_dir: Path) -> None:
        self.base_dir = base_dir
        self.cache: dict[Path, dict[str, Any]] = {}

    def load(self, path: Path) -> dict[str, Any]:
        rp = path.resolve()
        if rp not in self.cache:
            self.cache[rp] = json.loads(rp.read_text(encoding="utf-8"))
        return self.cache[rp]

    def resolve_ref(self, ref: str, current_file: Path) -> tuple[dict[str, Any], Path]:
        if "#" in ref:
            file_part, pointer = ref.split("#", 1)
        else:
            file_part, pointer = ref, ""
        target_file = (current_file.parent / file_part).resolve() if file_part else current_file.resolve()
        doc = self.load(target_file)
        if not pointer or pointer == "/":
            return doc, target_file
        node: Any = doc
        for part in pointer.lstrip("/").split("/"):
            node = node[part.replace("~1", "/").replace("~0", "~")]
        return node, target_file

    def validate(self, value: Any, schema: dict[str, Any], current_file: Path, path: str = "$") -> list[str]:
        errors: list[str] = []
        if "$ref" in schema:
            target, target_file = self.resolve_ref(schema["$ref"], current_file)
            errors.extend(self.validate(value, target, target_file, path))

        if "const" in schema and value != schema["const"]:
            errors.append(f"{path}: expected const {schema['const']!r}, got {value!r}")
            return errors

        if "enum" in schema and value not in schema["enum"]:
            errors.append(f"{path}: value {value!r} not in enum {schema['enum']!r}")

        if "oneOf" in schema:
            matches = sum(1 for sub in schema["oneOf"] if not self.validate(value, sub, current_file, path))
            if matches != 1:
                errors.append(f"{path}: matched {matches} branches of oneOf (expected 1)")

        expected_type = schema.get("type")
        if expected_type is not None:
            types = expected_type if isinstance(expected_type, list) else [expected_type]
            if not any(self._check_type(value, t) for t in types):
                errors.append(f"{path}: expected type {types}, got {type(value).__name__}")
                return errors

        if isinstance(value, str):
            if "minLength" in schema and len(value) < schema["minLength"]:
                errors.append(f"{path}: len < {schema['minLength']}")
            if "maxLength" in schema and len(value) > schema["maxLength"]:
                errors.append(f"{path}: len > {schema['maxLength']}")
            if "pattern" in schema and not re.search(schema["pattern"], value):
                errors.append(f"{path}: {value!r} does not match {schema['pattern']!r}")

        if isinstance(value, (int, float)) and not isinstance(value, bool):
            if "minimum" in schema and value < schema["minimum"]:
                errors.append(f"{path}: {value} < {schema['minimum']}")
            if "maximum" in schema and value > schema["maximum"]:
                errors.append(f"{path}: {value} > {schema['maximum']}")

        if isinstance(value, list):
            if "minItems" in schema and len(value) < schema["minItems"]:
                errors.append(f"{path}: array len < {schema['minItems']}")
            if "maxItems" in schema and len(value) > schema["maxItems"]:
                errors.append(f"{path}: array len > {schema['maxItems']}")
            if "items" in schema:
                for i, item in enumerate(value):
                    errors.extend(self.validate(item, schema["items"], current_file, f"{path}[{i}]"))

        if isinstance(value, dict):
            for req in schema.get("required", []):
                if req not in value:
                    errors.append(f"{path}: missing required field {req!r}")
            props = schema.get("properties", {})
            if schema.get("additionalProperties") is False:
                for k in value:
                    if k not in props:
                        errors.append(f"{path}: unexpected additional property {k!r}")
            for k, sub in props.items():
                if k in value:
                    errors.extend(self.validate(value[k], sub, current_file, f"{path}.{k}"))

        return errors

    @staticmethod
    def _check_type(value: Any, t: str) -> bool:
        if t == "null":
            return value is None
        if t == "boolean":
            return isinstance(value, bool)
        if t == "integer":
            return isinstance(value, int) and not isinstance(value, bool)
        if t == "number":
            return isinstance(value, (int, float)) and not isinstance(value, bool)
        if t == "string":
            return isinstance(value, str)
        if t == "array":
            return isinstance(value, list)
        if t == "object":
            return isinstance(value, dict)
        return True


def verify_sig(domain: str, obj: dict[str, Any], pub_b64url: str, expected_key_id: str) -> bool:
    sig_obj = obj.get("signature")
    if not sig_obj or sig_obj.get("alg") != "ed25519" or sig_obj.get("key_id") != expected_key_id:
        return False
    pub_raw = b64url_decode(pub_b64url)
    if sha256_prefixed(pub_raw) != expected_key_id:
        return False
    pub = Ed25519PublicKey.from_public_bytes(pub_raw)
    unsigned = {k: v for k, v in obj.items() if k != "signature"}
    signing_input = f"{domain}\n".encode("utf-8") + jcs_canonicalize(unsigned)
    try:
        pub.verify(b64url_decode(sig_obj["value"]), signing_input)
        return True
    except InvalidSignature:
        return False


def main() -> int:
    sv = SchemaValidator(SCHEMA_DIR)
    passed = 0
    failed = 0

    def check(name: str, ok: bool, detail: str = "") -> None:
        nonlocal passed, failed
        if ok:
            passed += 1
            print(f"[PASS] {name}")
        else:
            failed += 1
            print(f"[FAIL] {name}: {detail}")

    # 0. All schema files parse as valid JSON objects with $schema and $id
    schema_files = sorted(SCHEMA_DIR.rglob("*.schema.json"))
    for sf in schema_files:
        try:
            doc = sv.load(sf)
            ok = doc.get("$schema") == "https://json-schema.org/draft/2020-12/schema" and "$id" in doc
            check(f"schema parse {sf.relative_to(ROOT)}", ok, "missing $schema or $id")
        except Exception as exc:
            check(f"schema parse {sf.relative_to(ROOT)}", False, str(exc))

    keys = json.loads((CONF_DIR / "keys" / "test_keys.json").read_text(encoding="utf-8"))["keys"]
    owner_pub = keys["owner.local/alice"]["public_key_b64url"]
    owner_kid = keys["owner.local/alice"]["key_id"]
    key_by_inst = {
        "inst_dev001": (keys["inst_dev001"]["public_key_b64url"], keys["inst_dev001"]["key_id"]),
        "inst_res001": (keys["inst_res001"]["public_key_b64url"], keys["inst_res001"]["key_id"]),
    }

    # 1. Delegation certs
    for fname in ("delegation_developer.json", "delegation_researcher.json"):
        cert = json.loads((VALID_DIR / fname).read_text(encoding="utf-8"))
        sf = SCHEMA_DIR / "delegation-cert.schema.json"
        errs = sv.validate(cert, sv.load(sf), sf)
        check(f"valid schema {fname}", not errs, "; ".join(errs))
        check(f"valid sig {fname}", verify_sig("macaw:delegation:v0.1", cert, owner_pub, owner_kid))
        in_window = parse_utc(cert["issued_at"]) <= REF_NOW < parse_utc(cert["expires_at"])
        check(f"valid window {fname}", in_window)
        kid_match = sha256_prefixed(b64url_decode(cert["instance_public_key"])) == cert["instance_key_id"]
        check(f"key_id thumbprint {fname}", kid_match)

    # 2. Agent card
    card = json.loads((VALID_DIR / "agent_card_researcher.json").read_text(encoding="utf-8"))
    sf = SCHEMA_DIR / "agent-card.schema.json"
    errs = sv.validate(card, sv.load(sf), sf)
    check("valid schema agent_card_researcher.json", not errs, "; ".join(errs))
    check("valid sig agent_card_researcher.json", verify_sig("macaw:agent-card:v0.1", card, owner_pub, owner_kid))

    # 3. Capability tokens & attenuation
    cap_root = json.loads((VALID_DIR / "capability_root.json").read_text(encoding="utf-8"))
    cap_child = json.loads((VALID_DIR / "capability_attenuated.json").read_text(encoding="utf-8"))
    cap_sf = SCHEMA_DIR / "capability-token.schema.json"
    for name, tok, inst in (
        ("capability_root.json", cap_root, "inst_dev001"),
        ("capability_attenuated.json", cap_child, "inst_res001"),
    ):
        errs = sv.validate(tok, sv.load(cap_sf), cap_sf)
        check(f"valid schema {name}", not errs, "; ".join(errs))
        pub, kid = key_by_inst[inst]
        check(f"valid sig {name}", verify_sig("macaw:capability:v0.1", tok, pub, kid))

    attenuated_ok = (
        cap_root["delegatable"]
        and cap_child["parent_token_id"] == cap_root["token_id"]
        and set(cap_child["permissions"]).issubset(set(cap_root["permissions"]))
        and cap_child["project_id"] == cap_root["project_id"]
        and parse_utc(cap_child["expires_at"]) <= parse_utc(cap_root["expires_at"])
    )
    check("capability attenuation valid", attenuated_ok)

    # 4. Signed envelopes + payload schemas
    env_sf = SCHEMA_DIR / "envelope.schema.json"
    envelope_files = [
        "handshake_hello.json",
        "handshake_accept.json",
        "task_request.json",
        "task_update_accepted.json",
        "task_complete.json",
        "context_sync_delta.json",
        "message_simple.json",
        "agent_discover_query.json",
    ]
    loaded_envs: dict[str, dict[str, Any]] = {}
    for fname in envelope_files:
        env = json.loads((VALID_DIR / fname).read_text(encoding="utf-8"))
        loaded_envs[fname] = env
        errs = sv.validate(env, sv.load(env_sf), env_sf)
        check(f"envelope schema {fname}", not errs, "; ".join(errs))
        p_rel = PAYLOAD_SCHEMA_MAP[env["type"]]
        p_sf = SCHEMA_DIR / p_rel
        p_errs = sv.validate(env["payload"], sv.load(p_sf), p_sf)
        check(f"payload schema {fname}", not p_errs, "; ".join(p_errs))
        pub, kid = key_by_inst[env["sender_instance"]]
        check(f"envelope sig {fname}", verify_sig("macaw:envelope:v0.1", env, pub, kid))

    # Handshake peer nonce binding
    hello_nonce = loaded_envs["handshake_hello.json"]["payload"]["nonce"]
    accept_payload = loaded_envs["handshake_accept.json"]["payload"]
    res_pub = Ed25519PublicKey.from_public_bytes(b64url_decode(key_by_inst["inst_res001"][0]))
    try:
        res_pub.verify(
            b64url_decode(accept_payload["peer_nonce_signature"]["value"]),
            f"macaw:handshake-nonce:v0.1\n{hello_nonce}".encode("utf-8"),
        )
        nonce_ok = accept_payload["peer_nonce"] == hello_nonce
    except InvalidSignature:
        nonce_ok = False
    check("handshake mutual nonce binding", nonce_ok)

    # Task hash chain & transition check
    req_env = loaded_envs["task_request.json"]
    upd_env = loaded_envs["task_update_accepted.json"]
    cmp_env = loaded_envs["task_complete.json"]
    req_hash = sha256_prefixed(jcs_canonicalize({k: v for k, v in req_env.items() if k != "signature"}))
    upd_hash = sha256_prefixed(jcs_canonicalize({k: v for k, v in upd_env.items() if k != "signature"}))
    check(
        "task event hash chain",
        upd_env["payload"]["prev_event_hash"] == req_hash
        and cmp_env["payload"]["prev_event_hash"] == upd_hash,
    )
    check(
        "task transition PROPOSED->ACCEPTED valid",
        upd_env["payload"]["to_state"] in ALLOWED_TRANSITIONS[upd_env["payload"]["from_state"]],
    )

    # Context record content hash check
    rec = loaded_envs["context_sync_delta.json"]["payload"]["records"][0]
    check(
        "context record content_hash",
        sha256_prefixed(jcs_canonicalize(rec["content"])) == rec["content_hash"],
    )

    # 5. Work graph node
    wg = json.loads((VALID_DIR / "work_graph_task.json").read_text(encoding="utf-8"))
    wg_sf = SCHEMA_DIR / "work-graph-node.schema.json"
    wg_errs = sv.validate(wg, sv.load(wg_sf), wg_sf)
    check("valid schema work_graph_task.json", not wg_errs, "; ".join(wg_errs))

    # 6. JCS canonicalization golden vector
    jcs_vec = json.loads((VALID_DIR / "jcs_canonicalization.json").read_text(encoding="utf-8"))
    actual_jcs = jcs_canonicalize(jcs_vec["input"])
    check(
        "jcs golden vector",
        actual_jcs.decode("utf-8") == jcs_vec["canonical_utf8"]
        and sha256_prefixed(actual_jcs) == jcs_vec["sha256"],
    )

    # 7. HLC ordering
    hlc_vec = json.loads((VALID_DIR / "hlc_ordering.json").read_text(encoding="utf-8"))
    check(
        "hlc ordering cases",
        all(hlc_cmp(c["a"], c["b"]) == c["expected_cmp"] for c in hlc_vec["cases"]),
    )

    # 8. Negative vectors (MUST be rejected)
    tampered = json.loads((INVALID_DIR / "tampered_envelope.json").read_text(encoding="utf-8"))["document"]
    pub, kid = key_by_inst[tampered["sender_instance"]]
    check("reject tampered_envelope (SIGNATURE_INVALID)", not verify_sig("macaw:envelope:v0.1", tampered, pub, kid))

    escalated = json.loads((INVALID_DIR / "escalated_capability.json").read_text(encoding="utf-8"))["document"]
    check(
        "reject escalated_capability (PERMISSION_DENIED)",
        not set(escalated["permissions"]).issubset(set(cap_root["permissions"])),
    )

    bad_trans = json.loads((INVALID_DIR / "invalid_task_transition.json").read_text(encoding="utf-8"))["document"]
    check(
        "reject invalid_task_transition (INVALID_TRANSITION)",
        bad_trans["payload"]["to_state"] not in ALLOWED_TRANSITIONS[bad_trans["payload"]["from_state"]],
    )

    exp_case = json.loads((INVALID_DIR / "expired_delegation_cert.json").read_text(encoding="utf-8"))
    exp_ref = parse_utc(exp_case["reference_time"])
    check(
        "reject expired_delegation_cert (IDENTITY_INVALID)",
        not (parse_utc(exp_case["document"]["issued_at"]) <= exp_ref < parse_utc(exp_case["document"]["expires_at"])),
    )

    bad_env = json.loads((INVALID_DIR / "bad_schema_envelope.json").read_text(encoding="utf-8"))["document"]
    check("reject bad_schema_envelope (SCHEMA_INVALID)", bool(sv.validate(bad_env, sv.load(env_sf), env_sf)))

    print(f"\nSummary: {passed} passed, {failed} failed")
    return 0 if failed == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
