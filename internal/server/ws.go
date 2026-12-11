package server

import (
	"bufio"
	"crypto/sha1"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"net/http"
	"strings"
	"sync"
	"time"
)

// WebSocket mínimo (RFC 6455), só o necessário para o terminal:
// mensagens de texto/binárias, ping/pong e fechamento. Sem extensões.

const (
	wsText   = 1
	wsBinary = 2
	wsClose  = 8
	wsPing   = 9
	wsPong   = 10
	wsMaxMsg = 1 << 20
)

type wsConn struct {
	c         net.Conn
	br        *bufio.Reader
	wmu       sync.Mutex
	closeSent bool
}

func wsUpgrade(w http.ResponseWriter, r *http.Request) (*wsConn, error) {
	key := r.Header.Get("Sec-WebSocket-Key")
	if !strings.EqualFold(r.Header.Get("Upgrade"), "websocket") || key == "" {
		http.Error(w, "esperava websocket", http.StatusBadRequest)
		return nil, errors.New("não é websocket")
	}
	hj, ok := w.(http.Hijacker)
	if !ok {
		http.Error(w, "websocket indisponível", http.StatusInternalServerError)
		return nil, errors.New("sem hijack")
	}
	conn, brw, err := hj.Hijack()
	if err != nil {
		return nil, err
	}
	sum := sha1.Sum([]byte(key + "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"))
	_, err = brw.WriteString("HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n" +
		"Sec-WebSocket-Accept: " + base64.StdEncoding.EncodeToString(sum[:]) + "\r\n\r\n")
	if err == nil {
		err = brw.Flush()
	}
	if err != nil {
		conn.Close()
		return nil, err
	}
	conn.SetDeadline(time.Time{})
	return &wsConn{c: conn, br: brw.Reader}, nil
}

func (c *wsConn) Close() { c.c.Close() }

func (c *wsConn) Write(op byte, p []byte) error {
	hdr := []byte{0x80 | op, 0}
	switch n := len(p); {
	case n < 126:
		hdr[1] = byte(n)
	case n < 65536:
		hdr[1] = 126
		hdr = binary.BigEndian.AppendUint16(hdr, uint16(n))
	default:
		hdr[1] = 127
		hdr = binary.BigEndian.AppendUint64(hdr, uint64(n))
	}
	c.wmu.Lock()
	defer c.wmu.Unlock()
	if op == wsClose {
		if c.closeSent { // o quadro de fechamento só pode ir uma vez
			return nil
		}
		c.closeSent = true
	}
	c.c.SetWriteDeadline(time.Now().Add(30 * time.Second))
	if _, err := c.c.Write(hdr); err != nil {
		return err
	}
	_, err := c.c.Write(p)
	return err
}

// Read devolve a próxima mensagem de dados completa. Responde pings sozinho.
func (c *wsConn) Read() (op byte, msg []byte, err error) {
	for {
		var h [2]byte
		if _, err = io.ReadFull(c.br, h[:]); err != nil {
			return
		}
		fin, code := h[0]&0x80 != 0, h[0]&0x0f
		masked, n := h[1]&0x80 != 0, uint64(h[1]&0x7f)
		switch n {
		case 126:
			var b [2]byte
			if _, err = io.ReadFull(c.br, b[:]); err != nil {
				return
			}
			n = uint64(binary.BigEndian.Uint16(b[:]))
		case 127:
			var b [8]byte
			if _, err = io.ReadFull(c.br, b[:]); err != nil {
				return
			}
			n = binary.BigEndian.Uint64(b[:])
		}
		if !masked || n > wsMaxMsg || uint64(len(msg))+n > wsMaxMsg {
			return 0, nil, errors.New("quadro websocket inválido")
		}
		var mask [4]byte
		if _, err = io.ReadFull(c.br, mask[:]); err != nil {
			return
		}
		p := make([]byte, n)
		if _, err = io.ReadFull(c.br, p); err != nil {
			return
		}
		for i := range p {
			p[i] ^= mask[i%4]
		}
		switch code {
		case wsClose:
			c.Write(wsClose, nil)
			return 0, nil, io.EOF
		case wsPing:
			c.Write(wsPong, p)
		case wsPong:
		default:
			if code != 0 {
				op = code
			}
			msg = append(msg, p...)
			if fin {
				return op, msg, nil
			}
		}
	}
}

// wsWriter envia tudo que for escrito como mensagens binárias (saída do terminal).
type wsWriter struct{ c *wsConn }

func (w wsWriter) Write(p []byte) (int, error) {
	if err := w.c.Write(wsBinary, p); err != nil {
		return 0, err
	}
	return len(p), nil
}
