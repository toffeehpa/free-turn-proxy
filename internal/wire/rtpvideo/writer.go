package rtpvideo

import (
	"io"
	"net"
	"sync"
	"time"
)

const (
	frameInterval = time.Second / 60
	maxPackets    = 64
)

type packet struct {
	buf  []byte
	addr net.Addr
}

type frameWriter struct {
	packets [maxPackets]packet
	n       int
	next    time.Time
	timer   *time.Timer
	space   sync.Cond
	err     error
}

// WriteTo отправляет первый пакет после простоя сразу, чтобы не задерживать DTLS.
func (c *Conn) WriteTo(conn net.PacketConn, b []byte, addr net.Addr) (int, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	w := &c.writer
	// Если кадр заполнен, ждём следующего тика вместо досрочной отправки.
	for w.n == maxPackets {
		w.space.Wait()
	}
	if w.err != nil {
		return 0, w.err
	}
	p := &w.packets[w.n]
	size := c.MaxWire(len(b))
	if cap(p.buf) < size {
		p.buf = make([]byte, size)
	}
	p.buf = p.buf[:size]
	copy(p.buf[c.Overhead()-tagLen:], b)
	p.addr = addr
	w.n++
	now := time.Now()
	if w.timer == nil && !now.Before(w.next) {
		c.flush(conn, now)
		if w.err != nil {
			return 0, w.err
		}
	} else if w.timer == nil {
		w.timer = time.AfterFunc(w.next.Sub(now), func() {
			c.mu.Lock()
			defer c.mu.Unlock()
			if w.n > 0 {
				c.flush(conn, time.Now())
			}
		})
	}
	return len(b), nil
}

func (c *Conn) flush(conn net.PacketConn, now time.Time) {
	w := &c.writer
	ts := c.timestamp(now)
	for i := 0; i < w.n; i++ {
		p := &w.packets[i]
		buf := p.buf
		if w.n == 1 && c.pt == ptH264 {
			// У одиночного NAL заголовок короче FU-A на один байт.
			buf = buf[1:]
		}
		c.seal(buf, ts, i == 0, i == w.n-1)
		n, err := conn.WriteTo(buf, p.addr)
		if err == nil && n != len(buf) {
			err = io.ErrShortWrite
		}
		if err != nil {
			// Ошибку из таймера получит следующий WriteTo.
			w.err = err
			break
		}
	}
	w.next = now.Add(frameInterval)
	w.reset()
}

func (w *frameWriter) reset() {
	w.n = 0
	w.timer = nil
	w.space.Broadcast()
}

// Stop отменяет отложенную отправку при смене аллокации.
func (c *Conn) Stop() {
	c.mu.Lock()
	defer c.mu.Unlock()
	w := &c.writer
	if w.timer != nil {
		w.timer.Stop()
	}
	w.reset()
	w.err = net.ErrClosed
}
