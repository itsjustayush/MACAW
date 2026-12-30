package transport

import (
	"bufio"
	"crypto/rand"
	"crypto/sha1"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"strings"
	"sync"
)

const wsGUID = "258EAFA5-E914-47DA-95CA-C5AB0C85B11B"

// WebSocketConn is a minimal RFC 6455 WebSocket connection over stdlib net.Conn.
type WebSocketConn struct {
	conn   net.Conn
	br     *bufio.Reader
	rmu    sync.Mutex
	wmu    sync.Mutex
	closed bool
}

func computeAcceptKey(clientKey string) string {
	h := sha1.New()
	h.Write([]byte(strings.TrimSpace(clientKey) + wsGUID))
	return base64.StdEncoding.EncodeToString(h.Sum(nil))
}

// UpgradeWebSocket performs a server-side RFC 6455 handshake.
func UpgradeWebSocket(w http.ResponseWriter, r *http.Request) (*WebSocketConn, error) {
	if !strings.EqualFold(r.Header.Get("Upgrade"), "websocket") {
		return nil, errors.New("missing Upgrade: websocket header")
	}
	key := r.Header.Get("Sec-WebSocket-Key")
	if key == "" {
		return nil, errors.New("missing Sec-WebSocket-Key header")
	}
	hj, ok := w.(http.Hijacker)
	if !ok {
		return nil, errors.New("response writer does not support hijacking")
	}
	conn, rw, err := hj.Hijack()
	if err != nil {
		return nil, err
	}
	accept := computeAcceptKey(key)
	resp := fmt.Sprintf(
		"HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: %s\r\n\r\n",
		accept,
	)
	if _, err := rw.WriteString(resp); err != nil {
		_ = conn.Close()
		return nil, err
	}
	if err := rw.Flush(); err != nil {
		_ = conn.Close()
		return nil, err
	}
	return &WebSocketConn{conn: conn, br: rw.Reader}, nil
}

// DialWebSocket performs a minimal client-side RFC 6455 handshake (used by tests/CLI).
func DialWebSocket(addr, path string) (*WebSocketConn, error) {
	conn, err := net.Dial("tcp", addr)
	if err != nil {
		return nil, err
	}
	keyBytes := make([]byte, 16)
	if _, err := io.ReadFull(rand.Reader, keyBytes); err != nil {
		_ = conn.Close()
		return nil, err
	}
	key := base64.StdEncoding.EncodeToString(keyBytes)
	req := fmt.Sprintf(
		"GET %s HTTP/1.1\r\nHost: %s\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: %s\r\nSec-WebSocket-Version: 13\r\n\r\n",
		path, addr, key,
	)
	if _, err := conn.Write([]byte(req)); err != nil {
		_ = conn.Close()
		return nil, err
	}
	br := bufio.NewReader(conn)
	statusLine, err := br.ReadString('\n')
	if err != nil || !strings.Contains(statusLine, "101") {
		_ = conn.Close()
		return nil, fmt.Errorf("websocket upgrade failed: %q (%v)", statusLine, err)
	}
	expectedAccept := computeAcceptKey(key)
	acceptOK := false
	for {
		line, err := br.ReadString('\n')
		if err != nil {
			_ = conn.Close()
			return nil, err
		}
		trimmed := strings.TrimSpace(line)
		if trimmed == "" {
			break
		}
		if strings.HasPrefix(strings.ToLower(trimmed), "sec-websocket-accept:") {
			val := strings.TrimSpace(strings.SplitN(trimmed, ":", 2)[1])
			acceptOK = (val == expectedAccept)
		}
	}
	if !acceptOK {
		_ = conn.Close()
		return nil, errors.New("invalid Sec-WebSocket-Accept")
	}
	return &WebSocketConn{conn: conn, br: br}, nil
}

// ReadText reads the next UTF-8 text frame (automatically answering Ping frames).
func (ws *WebSocketConn) ReadText(maxBytes int64) ([]byte, error) {
	ws.rmu.Lock()
	defer ws.rmu.Unlock()
	for {
		var hdr [2]byte
		if _, err := io.ReadFull(ws.br, hdr[:]); err != nil {
			return nil, err
		}
		opcode := hdr[0] & 0x0F
		masked := (hdr[1] & 0x80) != 0
		length := int64(hdr[1] & 0x7F)
		switch length {
		case 126:
			var ext [2]byte
			if _, err := io.ReadFull(ws.br, ext[:]); err != nil {
				return nil, err
			}
			length = int64(binary.BigEndian.Uint16(ext[:]))
		case 127:
			var ext [8]byte
			if _, err := io.ReadFull(ws.br, ext[:]); err != nil {
				return nil, err
			}
			length = int64(binary.BigEndian.Uint64(ext[:]))
		}
		if maxBytes > 0 && length > maxBytes {
			return nil, fmt.Errorf("frame exceeds maxBytes (%d > %d)", length, maxBytes)
		}
		var maskKey [4]byte
		if masked {
			if _, err := io.ReadFull(ws.br, maskKey[:]); err != nil {
				return nil, err
			}
		}
		payload := make([]byte, length)
		if _, err := io.ReadFull(ws.br, payload); err != nil {
			return nil, err
		}
		if masked {
			for i := range payload {
				payload[i] ^= maskKey[i%4]
			}
		}
		switch opcode {
		case 0x1: // text
			return payload, nil
		case 0x8: // close
			return nil, io.EOF
		case 0x9: // ping -> pong
			_ = ws.writeFrame(0xA, payload, false)
		case 0xA: // pong
			continue
		default:
			continue
		}
	}
}

// WriteText writes an unmasked text frame (server -> client).
func (ws *WebSocketConn) WriteText(data []byte) error {
	return ws.writeFrame(0x1, data, false)
}

// WriteClientText writes a masked text frame (client -> server per RFC 6455).
func (ws *WebSocketConn) WriteClientText(data []byte) error {
	return ws.writeFrame(0x1, data, true)
}

func (ws *WebSocketConn) writeFrame(opcode byte, payload []byte, mask bool) error {
	ws.wmu.Lock()
	defer ws.wmu.Unlock()
	if ws.closed {
		return errors.New("websocket closed")
	}
	var hdr []byte
	hdr = append(hdr, 0x80|opcode)
	n := len(payload)
	maskBit := byte(0)
	if mask {
		maskBit = 0x80
	}
	switch {
	case n < 126:
		hdr = append(hdr, maskBit|byte(n))
	case n <= 65535:
		hdr = append(hdr, maskBit|126, byte(n>>8), byte(n))
	default:
		var ext [8]byte
		binary.BigEndian.PutUint64(ext[:], uint64(n))
		hdr = append(hdr, maskBit|127)
		hdr = append(hdr, ext[:]...)
	}
	if mask {
		var maskKey [4]byte
		if _, err := io.ReadFull(rand.Reader, maskKey[:]); err != nil {
			return err
		}
		hdr = append(hdr, maskKey[:]...)
		masked := make([]byte, n)
		for i := range payload {
			masked[i] = payload[i] ^ maskKey[i%4]
		}
		payload = masked
	}
	if _, err := ws.conn.Write(hdr); err != nil {
		return err
	}
	_, err := ws.conn.Write(payload)
	return err
}

// Close closes the underlying connection.
func (ws *WebSocketConn) Close() error {
	ws.wmu.Lock()
	if ws.closed {
		ws.wmu.Unlock()
		return nil
	}
	ws.closed = true
	ws.wmu.Unlock()
	_ = ws.conn.Close()
	return nil
}
