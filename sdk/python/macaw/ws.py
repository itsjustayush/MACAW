"""Minimal pure-stdlib RFC 6455 WebSocket client for MACAW v0.1."""

from __future__ import annotations

import base64
import hashlib
import os
import socket
import ssl
import struct
import threading
from urllib.parse import urlparse

_WS_GUID = "258EAFA5-E914-47DA-95CA-C5AB0C85B11B"


class WebSocketClient:
    """Thread-safe minimal RFC 6455 text-frame WebSocket client."""

    def __init__(self, sock: socket.socket, leftover: bytes = b"") -> None:
        self._sock = sock
        self._buf = bytearray(leftover)
        self._rmu = threading.Lock()
        self._wmu = threading.Lock()
        self._closed = False

    @classmethod
    def connect(cls, ws_url: str, timeout: float = 10.0) -> "WebSocketClient":
        parsed = urlparse(ws_url)
        if parsed.scheme not in ("ws", "wss"):
            raise ValueError(f"Unsupported WebSocket scheme: {parsed.scheme}")
        host = parsed.hostname or "127.0.0.1"
        port = parsed.port or (443 if parsed.scheme == "wss" else 80)
        path = parsed.path or "/"
        if parsed.query:
            path = f"{path}?{parsed.query}"

        raw_sock = socket.create_connection((host, port), timeout=timeout)
        if parsed.scheme == "wss":
            ctx = ssl.create_default_context()
            sock: socket.socket = ctx.wrap_socket(raw_sock, server_hostname=host)
        else:
            sock = raw_sock

        key = base64.b64encode(os.urandom(16)).decode("ascii")
        expected_accept = base64.b64encode(
            hashlib.sha1((key + _WS_GUID).encode("ascii")).digest()
        ).decode("ascii")

        host_hdr = f"{host}:{port}" if parsed.port else host
        req = (
            f"GET {path} HTTP/1.1\r\n"
            f"Host: {host_hdr}\r\n"
            "Upgrade: websocket\r\n"
            "Connection: Upgrade\r\n"
            f"Sec-WebSocket-Key: {key}\r\n"
            "Sec-WebSocket-Version: 13\r\n\r\n"
        )
        sock.sendall(req.encode("ascii"))

        data = bytearray()
        while b"\r\n\r\n" not in data:
            chunk = sock.recv(4096)
            if not chunk:
                sock.close()
                raise ConnectionError("Connection closed during WebSocket handshake")
            data.extend(chunk)

        sep = data.index(b"\r\n\r\n")
        header_text = data[:sep].decode("iso-8859-1")
        leftover = bytes(data[sep + 4 :])
        lines = header_text.split("\r\n")
        if "101" not in lines[0]:
            sock.close()
            raise ConnectionError(f"WebSocket upgrade rejected: {lines[0]}")

        accept_ok = False
        for line in lines[1:]:
            if ":" in line:
                k, v = line.split(":", 1)
                if k.strip().lower() == "sec-websocket-accept":
                    accept_ok = v.strip() == expected_accept
        if not accept_ok:
            sock.close()
            raise ConnectionError("Invalid Sec-WebSocket-Accept header")

        sock.settimeout(timeout)
        return cls(sock, leftover=leftover)

    def _read_exact(self, n: int) -> bytes:
        while len(self._buf) < n:
            chunk = self._sock.recv(max(4096, n - len(self._buf)))
            if not chunk:
                raise EOFError("WebSocket connection closed")
            self._buf.extend(chunk)
        out = bytes(self._buf[:n])
        del self._buf[:n]
        return out

    def _send_frame(self, opcode: int, payload: bytes) -> None:
        with self._wmu:
            if self._closed:
                raise ConnectionError("WebSocket already closed")
            header = bytearray([0x80 | opcode])
            length = len(payload)
            if length < 126:
                header.append(0x80 | length)
            elif length <= 65535:
                header.append(0x80 | 126)
                header.extend(struct.pack("!H", length))
            else:
                header.append(0x80 | 127)
                header.extend(struct.pack("!Q", length))
            mask = os.urandom(4)
            header.extend(mask)
            masked = bytes(b ^ mask[i % 4] for i, b in enumerate(payload))
            self._sock.sendall(bytes(header) + masked)

    def send_text(self, text: str) -> None:
        self._send_frame(0x1, text.encode("utf-8"))

    def recv_text(self, timeout: float | None = None) -> str:
        with self._rmu:
            prev_timeout = self._sock.gettimeout()
            if timeout is not None:
                self._sock.settimeout(timeout)
            try:
                while True:
                    hdr = self._read_exact(2)
                    opcode = hdr[0] & 0x0F
                    masked = (hdr[1] & 0x80) != 0
                    length = hdr[1] & 0x7F
                    if length == 126:
                        length = struct.unpack("!H", self._read_exact(2))[0]
                    elif length == 127:
                        length = struct.unpack("!Q", self._read_exact(8))[0]
                    mask_key = self._read_exact(4) if masked else b""
                    payload = self._read_exact(length)
                    if masked:
                        payload = bytes(b ^ mask_key[i % 4] for i, b in enumerate(payload))
                    if opcode == 0x1:
                        return payload.decode("utf-8")
                    if opcode == 0x8:
                        raise EOFError("WebSocket closed by server")
                    if opcode == 0x9:
                        self._send_frame(0xA, payload)
            finally:
                if timeout is not None:
                    self._sock.settimeout(prev_timeout)

    def close(self) -> None:
        with self._wmu:
            if self._closed:
                return
            self._closed = True
            try:
                self._sock.sendall(bytes([0x88, 0x80]) + os.urandom(4))
            except OSError:
                pass
            try:
                self._sock.close()
            except OSError:
                pass
