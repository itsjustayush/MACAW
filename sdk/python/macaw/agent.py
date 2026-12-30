"""MACAW v0.1 Python SDK Agent client."""

from __future__ import annotations

import json
import re
import socket
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import dataclass
from typing import Any, Callable

import time
from .crypto import (
    DOMAIN_AGENT_CARD,
    DOMAIN_ENVELOPE,
    PROTOCOL_NAME,
    PROTOCOL_VERSION,
    KeyPair,
    issue_delegation_cert,
    jcs_canonicalize,
    random_id,
    random_nonce,
    sha256_prefixed,
    utc_now_rfc3339,
    verify_nonce_signature,
)
from .ws import WebSocketClient


class MacawError(RuntimeError):
    """Raised when a MACAW server returns a protocol error envelope."""

    def __init__(self, code: str, message: str, retryable: bool = False, envelope: dict[str, Any] | None = None) -> None:
        super().__init__(f"{code}: {message}")
        self.code = code
        self.message = message
        self.retryable = retryable
        self.envelope = envelope


@dataclass(frozen=True)
class Message:
    """User-friendly view of an incoming MACAW envelope."""

    message_id: str
    type: str
    sender: str
    sender_instance: str
    recipient: str
    conversation_id: str
    project_id: str | None
    timestamp: str
    payload: dict[str, Any]
    reply_to: str | None
    raw: dict[str, Any]

    @property
    def content(self) -> str:
        return str(self.payload.get("content", ""))

    @classmethod
    def from_envelope(cls, env: dict[str, Any]) -> "Message":
        return cls(
            message_id=env["message_id"],
            type=env["type"],
            sender=env["sender"],
            sender_instance=env["sender_instance"],
            recipient=env["recipient"],
            conversation_id=env["conversation_id"],
            project_id=env.get("project_id"),
            timestamp=env["timestamp"],
            payload=env.get("payload", {}),
            reply_to=env.get("reply_to"),
            raw=env,
        )


def _slugify(name: str) -> str:
    s = re.sub(r"[^a-z0-9._-]+", "-", name.lower()).strip("-")
    return s or "agent"


class Agent:
    """High-level MACAW v0.1 Agent client supporting HTTP and WebSocket."""

    def __init__(
        self,
        name: str,
        *,
        agent_id: str | None = None,
        owner_id: str = "owner.local/alice",
        owner_key: KeyPair | None = None,
        instance_key: KeyPair | None = None,
        instance_id: str | None = None,
        description: str = "",
        hub_agent_id: str = "agent.local/hub",
    ) -> None:
        self.name = name
        self.agent_id = agent_id or f"agent.local/{_slugify(name)}"
        self.owner_id = owner_id
        self.owner_key = owner_key or KeyPair.from_test_owner(owner_id)
        self.instance_key = instance_key or KeyPair.generate()
        self.instance_id = instance_id or random_id("inst", 6)
        self.description = description
        self.hub_agent_id = hub_agent_id

        self.delegation_cert = issue_delegation_cert(
            owner_id=self.owner_id,
            owner_key=self.owner_key,
            agent_id=self.agent_id,
            instance_id=self.instance_id,
            instance_key=self.instance_key,
        )

        self.base_url: str | None = None
        self.hub_public_key: str | None = None
        self.ws: WebSocketClient | None = None
        self._handlers: dict[str, list[Callable[[Message], Any]]] = {}
        self._connected_transport: str | None = None

    def _build_envelope(
        self,
        msg_type: str,
        recipient: str,
        payload: dict[str, Any],
        *,
        conversation_id: str | None = None,
        project_id: str | None = None,
        reply_to: str | None = None,
        idempotency_key: str | None = None,
        expires_in_seconds: int | None = 3600,
    ) -> dict[str, Any]:
        msg_id = random_id("msg", 8)
        env: dict[str, Any] = {
            "protocol": PROTOCOL_NAME,
            "version": PROTOCOL_VERSION,
            "message_id": msg_id,
            "idempotency_key": idempotency_key or random_id("idem", 8),
            "type": msg_type,
            "sender": self.agent_id,
            "sender_instance": self.instance_id,
            "recipient": recipient,
            "conversation_id": conversation_id or random_id("conv", 6),
            "project_id": project_id,
            "timestamp": utc_now_rfc3339(),
            "reply_to": reply_to,
            "payload": payload,
        }
        if expires_in_seconds is not None:
            env["expires_at"] = utc_now_rfc3339(expires_in_seconds)
        return self.instance_key.sign_object(DOMAIN_ENVELOPE, env)

    def _http_post_envelope(self, env: dict[str, Any], timeout: float = 10.0) -> dict[str, Any]:
        if not self.base_url:
            raise RuntimeError("Agent is not connected; call connect() first")
        data = json.dumps(env, ensure_ascii=False).encode("utf-8")
        req = urllib.request.Request(
            f"{self.base_url}/macaw/v0.1/messages",
            data=data,
            headers={"Content-Type": "application/json"},
            method="POST",
        )
        try:
            with urllib.request.urlopen(req, timeout=timeout) as resp:
                return json.loads(resp.read().decode("utf-8"))
        except urllib.error.HTTPError as exc:
            body = exc.read().decode("utf-8", errors="replace")
            try:
                err_env = json.loads(body)
            except json.JSONDecodeError:
                raise MacawError("TRANSPORT_UNAVAILABLE", f"HTTP {exc.code}: {body}") from exc
            if isinstance(err_env, dict) and err_env.get("type") == "error":
                p = err_env.get("payload", {})
                raise MacawError(
                    p.get("code", "INTERNAL_ERROR"),
                    p.get("message", f"HTTP {exc.code}"),
                    bool(p.get("retryable", False)),
                    envelope=err_env,
                ) from exc
            if isinstance(err_env, dict) and err_env.get("type") == "handshake.reject":
                p = err_env.get("payload", {})
                raise MacawError(
                    p.get("error_code", "POLICY_DENIED"),
                    p.get("reason", "Handshake rejected"),
                    False,
                    envelope=err_env,
                ) from exc
            raise MacawError("INTERNAL_ERROR", f"HTTP {exc.code}: {body}") from exc

    def _verify_handshake_accept(self, nonce: str, resp: dict[str, Any]) -> None:
        if resp.get("type") == "handshake.reject":
            p = resp.get("payload", {})
            raise MacawError(p.get("error_code", "POLICY_DENIED"), p.get("reason", "handshake rejected"), envelope=resp)
        if resp.get("type") != "handshake.accept":
            raise MacawError("INTERNAL_ERROR", f"Unexpected handshake response type: {resp.get('type')}", envelope=resp)
        payload = resp.get("payload", {})
        if payload.get("peer_nonce") != nonce:
            raise MacawError("SIGNATURE_INVALID", "Handshake peer_nonce mismatch", envelope=resp)
        hub_cert = payload.get("delegation_cert") or {}
        hub_pub = hub_cert.get("instance_public_key")
        if hub_pub:
            if not verify_nonce_signature(nonce, payload.get("peer_nonce_signature", {}), hub_pub):
                raise MacawError("SIGNATURE_INVALID", "Hub peer_nonce_signature failed verification", envelope=resp)
            self.hub_public_key = hub_pub

    def connect(
        self,
        url: str = "http://127.0.0.1:7700",
        *,
        transport: str = "http",
        timeout: float = 10.0,
    ) -> dict[str, Any]:
        """Connect and perform signed handshake.hello -> handshake.accept."""
        self.base_url = url.rstrip("/")
        nonce = random_nonce()
        hello = self._build_envelope(
            "handshake.hello",
            self.hub_agent_id,
            {
                "phase": "hello",
                "supported_versions": [PROTOCOL_VERSION],
                "encodings": ["json"],
                "transports": ["http", "websocket"],
                "features": ["sig.ed25519", "tasks.contracts"],
                "nonce": nonce,
                "delegation_cert": self.delegation_cert,
                "max_frame_bytes": 1048576,
            },
            expires_in_seconds=300,
        )
        if transport == "websocket":
            parsed = urllib.parse.urlparse(self.base_url)
            ws_scheme = "wss" if parsed.scheme == "https" else "ws"
            ws_url = f"{ws_scheme}://{parsed.netloc}/macaw/v0.1/ws"
            self.ws = WebSocketClient.connect(ws_url, timeout=timeout)
            self.ws.send_text(json.dumps(hello, ensure_ascii=False))
            resp = json.loads(self.ws.recv_text(timeout=timeout))
        elif transport == "http":
            resp = self._http_post_envelope(hello, timeout=timeout)
        else:
            raise ValueError(f"Unsupported transport: {transport}")

        self._verify_handshake_accept(nonce, resp)
        self._connected_transport = transport
        return resp

    def health(self) -> dict[str, Any]:
        if not self.base_url:
            raise RuntimeError("Agent is not connected; call connect() first")
        with urllib.request.urlopen(f"{self.base_url}/macaw/v0.1/health", timeout=10.0) as resp:
            return json.loads(resp.read().decode("utf-8"))

    def register(
        self,
        *,
        capabilities: list[str],
        visibility: str = "org",
        status: str = "available",
        ttl_seconds: int = 120,
    ) -> dict[str, Any]:
        """Publish an Owner-signed Agent Card to the registry."""
        card = {
            "card_type": "macaw.agent-card",
            "version": PROTOCOL_VERSION,
            "agent_id": self.agent_id,
            "owner_id": self.owner_id,
            "display_name": self.name,
            "description": self.description,
            "capabilities": list(capabilities),
            "protocol_versions": [PROTOCOL_VERSION],
            "transports": ["http", "websocket"],
            "status": status,
            "visibility": visibility,
            "ttl_seconds": ttl_seconds,
            "updated_at": utc_now_rfc3339(),
        }
        signed_card = self.owner_key.sign_object(DOMAIN_AGENT_CARD, card)
        env = self._build_envelope(
            "agent.discover",
            self.hub_agent_id,
            {"op": "announce", "agent_card": signed_card},
        )
        return self._http_post_envelope(env)

    def withdraw(self) -> dict[str, Any]:
        env = self._build_envelope(
            "agent.discover",
            self.hub_agent_id,
            {"op": "withdraw", "agent_id": self.agent_id},
        )
        return self._http_post_envelope(env)

    def discover(
        self,
        *,
        capabilities_all: list[str] | None = None,
        capabilities_any: list[str] | None = None,
        status: str | None = None,
        limit: int = 50,
    ) -> list[dict[str, Any]]:
        query: dict[str, Any] = {"protocol_version": PROTOCOL_VERSION, "limit": limit}
        if capabilities_all:
            query["capabilities_all"] = capabilities_all
        if capabilities_any:
            query["capabilities_any"] = capabilities_any
        if status:
            query["status"] = status
        env = self._build_envelope(
            "agent.discover",
            self.hub_agent_id,
            {"op": "query", "query": query},
        )
        resp = self._http_post_envelope(env)
        return resp.get("payload", {}).get("results") or []

    def send_raw(self, env: dict[str, Any]) -> dict[str, Any]:
        return self._http_post_envelope(env)

    def send(
        self,
        to: str,
        content: str,
        *,
        conversation_id: str | None = None,
        project_id: str | None = None,
        reply_to: str | None = None,
        content_type: str = "text/markdown",
        idempotency_key: str | None = None,
    ) -> dict[str, Any]:
        env = self._build_envelope(
            "message",
            to,
            {"content": content, "content_type": content_type},
            conversation_id=conversation_id,
            project_id=project_id,
            reply_to=reply_to,
            idempotency_key=idempotency_key,
        )
        return self._http_post_envelope(env)

    def request_task(
        self,
        to: str,
        contract: dict[str, Any],
        *,
        conversation_id: str | None = None,
        note: str | None = None,
    ) -> dict[str, Any]:
        payload: dict[str, Any] = {"contract": contract}
        if note:
            payload["note"] = note
        env = self._build_envelope(
            "task.request",
            to,
            payload,
            conversation_id=conversation_id,
            project_id=contract.get("project_id"),
        )
        return self._http_post_envelope(env)

    def update_task(
        self,
        to: str,
        contract_id: str,
        from_state: str,
        to_state: str,
        *,
        summary: str = "",
        progress_pct: float | None = None,
        project_id: str | None = None,
        conversation_id: str | None = None,
        reply_to: str | None = None,
    ) -> dict[str, Any]:
        payload: dict[str, Any] = {
            "contract_id": contract_id,
            "from_state": from_state,
            "to_state": to_state,
        }
        if summary:
            payload["summary"] = summary
        if progress_pct is not None:
            payload["progress_pct"] = progress_pct
        env = self._build_envelope(
            "task.update",
            to,
            payload,
            conversation_id=conversation_id,
            project_id=project_id,
            reply_to=reply_to,
        )
        return self._http_post_envelope(env)

    def complete_task(
        self,
        to: str,
        contract_id: str,
        summary: str,
        deliverables: list[dict[str, Any]],
        *,
        project_id: str | None = None,
        conversation_id: str | None = None,
        reply_to: str | None = None,
    ) -> dict[str, Any]:
        env = self._build_envelope(
            "task.complete",
            to,
            {
                "contract_id": contract_id,
                "status": "COMPLETED",
                "summary": summary,
                "deliverables": deliverables,
            },
            conversation_id=conversation_id,
            project_id=project_id,
            reply_to=reply_to,
        )
        return self._http_post_envelope(env)

    def sync_context(
        self,
        space_id: str,
        key: str,
        content: Any,
        *,
        version: int = 1,
        op: str = "put",
        prev_hashes: list[str] | None = None,
        conflict_policy: str = "human_mediated",
        retention: str = "project",
        record_id: str | None = None,
        to: str | None = None,
        conversation_id: str | None = None,
    ) -> dict[str, Any]:
        """Publish a versioned HLC-stamped record into a Shared Context Space."""
        now_ms = int(time.time() * 1000)
        body_bytes = b"" if op == "delete" else jcs_canonicalize(content)
        content_hash = sha256_prefixed(body_bytes)
        record: dict[str, Any] = {
            "record_id": record_id or random_id("rec", 6),
            "space_id": space_id,
            "key": key,
            "version": version,
            "prev_hashes": prev_hashes or [],
            "op": op,
            "content_hash": content_hash,
            "conflict_policy": conflict_policy,
            "retention": retention,
            "source_agent": self.agent_id,
            "source_instance": self.instance_id,
            "hlc": {"wall_ms": now_ms, "logical": 0, "node_id": self.instance_id},
            "timestamp": utc_now_rfc3339(),
        }
        if op != "delete":
            record["content"] = content
        env = self._build_envelope(
            "context.sync",
            to or self.hub_agent_id,
            {
                "space_id": space_id,
                "sync_mode": "delta",
                "cursor": "cur_000000",
                "records": [record],
            },
            conversation_id=conversation_id,
        )
        return self._http_post_envelope(env)

    def get_context(
        self,
        space_id: str,
        *,
        mode: str = "snapshot",
        since_cursor: str | None = None,
    ) -> dict[str, Any]:
        if not self.base_url:
            raise RuntimeError("Agent is not connected; call connect() first")
        params: dict[str, str] = {"space_id": space_id, "mode": mode}
        if since_cursor is not None:
            params["since_cursor"] = since_cursor
        qs = urllib.parse.urlencode(params)
        with urllib.request.urlopen(f"{self.base_url}/macaw/v0.1/context?{qs}", timeout=10.0) as resp:
            return json.loads(resp.read().decode("utf-8"))

    def get_tasks(self, project_id: str | None = None) -> list[dict[str, Any]]:
        if not self.base_url:
            raise RuntimeError("Agent is not connected; call connect() first")
        qs = f"?{urllib.parse.urlencode({'project_id': project_id})}" if project_id else ""
        with urllib.request.urlopen(f"{self.base_url}/macaw/v0.1/tasks{qs}", timeout=10.0) as resp:
            return json.loads(resp.read().decode("utf-8")).get("tasks", [])

    def get_conflicts(self, scope_id: str | None = None) -> list[dict[str, Any]]:
        if not self.base_url:
            raise RuntimeError("Agent is not connected; call connect() first")
        qs = f"?{urllib.parse.urlencode({'scope_id': scope_id})}" if scope_id else ""
        with urllib.request.urlopen(f"{self.base_url}/macaw/v0.1/conflicts{qs}", timeout=10.0) as resp:
            return json.loads(resp.read().decode("utf-8")).get("conflicts", [])

    def poll_inbox(self) -> list[Message]:
        if not self.base_url:
            raise RuntimeError("Agent is not connected; call connect() first")
        qs = urllib.parse.urlencode({"agent_id": self.agent_id})
        with urllib.request.urlopen(f"{self.base_url}/macaw/v0.1/inbox?{qs}", timeout=10.0) as resp:
            body = json.loads(resp.read().decode("utf-8"))
        return [Message.from_envelope(env) for env in body.get("messages", [])]

    def receive_ws(self, timeout: float = 5.0) -> Message:
        if self.ws is None:
            raise RuntimeError("Not connected via WebSocket; pass transport='websocket' to connect()")
        raw = self.ws.recv_text(timeout=timeout)
        return Message.from_envelope(json.loads(raw))

    def on_message(self, fn: Callable[[Message], Any] | None = None, *, msg_type: str = "*"):
        """Decorator registering a handler for incoming messages."""
        def decorator(func: Callable[[Message], Any]) -> Callable[[Message], Any]:
            self._handlers.setdefault(msg_type, []).append(func)
            return func
        if fn is not None:
            return decorator(fn)
        return decorator

    def dispatch(self, msg: Message) -> None:
        for handler in self._handlers.get(msg.type, []) + self._handlers.get("*", []):
            handler(msg)

    def run(self, *, max_messages: int | None = None, poll_interval: float = 1.0) -> None:
        """Blocking loop processing WebSocket frames (if connected via WS) or inbox polling."""
        handled = 0
        try:
            while max_messages is None or handled < max_messages:
                if self.ws is not None:
                    try:
                        msg = self.receive_ws(timeout=poll_interval)
                    except socket.timeout:
                        continue
                    self.dispatch(msg)
                    handled += 1
                else:
                    msgs = self.poll_inbox()
                    for m in msgs:
                        self.dispatch(m)
                        handled += 1
                        if max_messages is not None and handled >= max_messages:
                            return
                    if not msgs:
                        import time
                        time.sleep(poll_interval)
        except (KeyboardInterrupt, EOFError):
            return

    def close(self) -> None:
        if self.ws is not None:
            self.ws.close()
            self.ws = None
