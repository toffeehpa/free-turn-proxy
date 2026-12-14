// SPDX-License-Identifier: MIT

// Package rtpvideo упаковывает датаграммы в группы с общим RTP timestamp.
package rtpvideo

import (
	"crypto/cipher"
	"crypto/hkdf"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"sync"
	"time"

	"golang.org/x/crypto/chacha20poly1305"
)

const (
	KeyLen    = chacha20poly1305.KeySize
	rtpHdrLen = 12
	nonceEnd  = rtpHdrLen + chacha20poly1305.NonceSize
	VP8       = "rtpvp8"
	H264      = "rtph264"
	ptVP8     = 96
	ptH264    = 102
	tagLen    = chacha20poly1305.Overhead
	rtpMarker = 0x80
	clockRate = 90000
)

type State struct {
	pt             byte
	client, server cipher.AEAD
}

func NewState(profile string, key []byte) (*State, error) {
	var pt byte
	switch profile {
	case VP8:
		pt = ptVP8
	case H264:
		pt = ptH264
	default:
		return nil, fmt.Errorf("rtpvideo:unknown profile %q", profile)
	}
	if len(key) != KeyLen {
		return nil, fmt.Errorf("rtpvideo:key must be %d bytes (got %d)", KeyLen, len(key))
	}
	// При смене профиля у сервера может остаться прежний ключ.
	keys, err := hkdf.Key(sha256.New, key, nil, "freeturn/"+profile+"/v1", 2*KeyLen)
	if err != nil {
		return nil, err
	}
	client, err := chacha20poly1305.New(keys[:KeyLen])
	if err != nil {
		return nil, err
	}
	server, err := chacha20poly1305.New(keys[KeyLen:])
	if err != nil {
		return nil, err
	}
	return &State{pt: pt, client: client, server: server}, nil
}

type Conn struct {
	pt     byte
	tx, rx cipher.AEAD
	ssrc   [4]byte
	start  time.Time
	base   uint32

	mu           sync.Mutex
	seq, picture uint16
	nonce        [chacha20poly1305.NonceSize]byte
	writer       frameWriter
}

func NewConn(profile string, key []byte, isServer bool) (*Conn, error) {
	s, err := NewState(profile, key)
	if err != nil {
		return nil, err
	}
	return NewConnFromState(s, isServer)
}

func NewConnFromState(s *State, isServer bool) (*Conn, error) {
	if s == nil {
		return nil, errors.New("rtpvideo:nil state")
	}
	c := &Conn{pt: s.pt, tx: s.client, rx: s.server, start: time.Now()}
	c.writer.space.L = &c.mu
	if isServer {
		c.tx, c.rx = c.rx, c.tx
	}
	var rnd [12]byte
	if _, err := rand.Read(rnd[:]); err != nil {
		return nil, err
	}
	copy(c.ssrc[:], rnd[:4])
	c.seq = binary.BigEndian.Uint16(rnd[4:6])
	c.picture = binary.BigEndian.Uint16(rnd[6:8])
	c.base = binary.BigEndian.Uint32(rnd[8:])
	if _, err := rand.Read(c.nonce[:]); err != nil {
		return nil, err
	}
	return c, nil
}

// WrapInPlace отправляет одиночный NAL. В очереди оставляем ещё байт под FU-A.
func (c *Conn) HeaderLen() int {
	if c.pt == ptH264 {
		return nonceEnd + 1
	}
	return nonceEnd + 4
}

func (c *Conn) Overhead() int {
	if c.pt == ptH264 {
		return nonceEnd + 2 + tagLen
	}
	return nonceEnd + 4 + tagLen
}

func (c *Conn) MaxWire(n int) int { return c.Overhead() + n }

func (c *Conn) WrapInto(dst, payload []byte) (int, error) {
	if len(payload) > len(dst)-c.HeaderLen()-tagLen {
		return 0, errors.New("rtpvideo:dst buffer too small")
	}
	copy(dst[c.HeaderLen():], payload)
	return c.WrapInPlace(dst, len(payload))
}

func (c *Conn) WrapInPlace(buf []byte, plainLen int) (int, error) {
	overhead := c.HeaderLen() + tagLen
	if plainLen < 0 || plainLen > len(buf)-overhead {
		return 0, errors.New("rtpvideo:dst buffer too small")
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	c.seal(buf[:overhead+plainLen], c.timestamp(time.Now()), true, true)
	return overhead + plainLen, nil
}

func (c *Conn) timestamp(now time.Time) uint32 {
	d := now.Sub(c.start)
	ticks := d/time.Second*clockRate + (d%time.Second*clockRate+time.Second/2)/time.Second
	return c.base + uint32(ticks) //nolint:gosec // RTP timestamp по модулю 2^32
}

func (c *Conn) seal(buf []byte, ts uint32, first, last bool) {
	buf[0], buf[1] = 0x80, c.pt
	if last {
		buf[1] |= rtpMarker
	}
	binary.BigEndian.PutUint16(buf[2:4], c.seq)
	c.seq++
	binary.BigEndian.PutUint32(buf[4:8], ts)
	copy(buf[8:12], c.ssrc[:])
	copy(buf[rtpHdrLen:nonceEnd], c.nonce[:])
	for i := len(c.nonce) - 1; i >= 0; i-- {
		c.nonce[i]++
		if c.nonce[i] != 0 {
			break
		}
	}

	if c.pt == ptH264 {
		putH264(buf[nonceEnd:], first, last)
	} else {
		c.putVP8(buf[nonceEnd:], first)
	}
	c.tx.Seal(buf[nonceEnd:nonceEnd], buf[rtpHdrLen:nonceEnd], buf[nonceEnd:len(buf)-c.tx.Overhead()], buf[:nonceEnd])
}

func (c *Conn) Unwrap(wire, dst []byte) (int, error) {
	plain, err := c.UnwrapInPlace(wire)
	if err != nil {
		return 0, err
	}
	if len(plain) > len(dst) {
		return 0, errors.New("rtpvideo:dst buffer too small")
	}
	return copy(dst, plain), nil
}

func (c *Conn) UnwrapInPlace(wire []byte) ([]byte, error) {
	if len(wire) < c.HeaderLen()+tagLen || wire[0] != 0x80 || wire[1]&^rtpMarker != c.pt {
		return nil, errors.New("rtpvideo:invalid packet")
	}
	ct := wire[nonceEnd:]
	plain, err := c.rx.Open(ct[:0], wire[rtpHdrLen:nonceEnd], ct, wire[:nonceEnd])
	if err != nil {
		return nil, fmt.Errorf("rtpvideo:AEAD open: %w", err)
	}
	if c.pt == ptH264 {
		return unwrapH264(plain, wire[1]&rtpMarker != 0)
	}
	if plain[0]&^0x10 != 0x80 || plain[1] != 0x80 || plain[2]&0x80 == 0 {
		return nil, errors.New("rtpvideo:invalid VP8 descriptor")
	}
	return plain[4:], nil
}

func (c *Conn) putVP8(buf []byte, first bool) {
	// Дескриптор VP8 (X, S, PictureID) зашифрован вместе с датаграммой.
	buf[0], buf[1] = 0x80, 0x80
	if first {
		buf[0] |= 0x10
		c.picture++
	}
	binary.BigEndian.PutUint16(buf[2:4], 0x8000|c.picture)
}
