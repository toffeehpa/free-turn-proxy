package rtpvideo

import (
	"bytes"
	"errors"
	"io"
	"net"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"github.com/pion/rtp"
	"github.com/pion/rtp/codecs"
)

func pair(t *testing.T, profile string) (*Conn, *Conn) {
	t.Helper()
	st, err := NewState(profile, make([]byte, KeyLen))
	if err != nil {
		t.Fatal(err)
	}
	client, err := NewConnFromState(st, false)
	if err != nil {
		t.Fatal(err)
	}
	server, err := NewConnFromState(st, true)
	if err != nil {
		t.Fatal(err)
	}
	return client, server
}

func TestRoundTrip(t *testing.T) {
	t.Parallel()
	for _, profile := range []string{VP8, H264} {
		t.Run(profile, func(t *testing.T) {
			c, s := pair(t, profile)
			for _, n := range []int{0, 1, 1232, 2112} {
				want := bytes.Repeat([]byte{0x42}, n)
				buf := make([]byte, c.MaxWire(n))
				copy(buf[c.HeaderLen():], want)
				m, err := c.WrapInPlace(buf, n)
				if err != nil || m != c.HeaderLen()+n+tagLen {
					t.Fatalf("wrap: %d %v", m, err)
				}
				got, err := s.UnwrapInPlace(buf[:m])
				if err != nil || !bytes.Equal(got, want) {
					t.Fatalf("unwrap: %d %v", len(got), err)
				}
				m, err = s.WrapInto(buf, want)
				if err != nil {
					t.Fatal(err)
				}
				out := make([]byte, n)
				if size, err := c.Unwrap(buf[:m], out); err != nil || size != n || !bytes.Equal(out, want) {
					t.Fatalf("reply: %d %v", size, err)
				}
			}
		})
	}
}

func TestInvalidPacket(t *testing.T) {
	t.Parallel()
	for _, profile := range []string{VP8, H264} {
		t.Run(profile, func(t *testing.T) {
			c, s := pair(t, profile)
			if _, err := NewState(profile, make([]byte, KeyLen-1)); err == nil {
				t.Fatal("short key")
			}
			other, err := NewConn(profile, bytes.Repeat([]byte{1}, KeyLen), true)
			if err != nil {
				t.Fatal(err)
			}
			wire := make([]byte, c.MaxWire(1))
			n, err := c.WrapInto(wire, []byte{1})
			if err != nil {
				t.Fatal(err)
			}
			wire = wire[:n]
			for _, peer := range []*Conn{other, c} {
				if _, err = peer.UnwrapInPlace(bytes.Clone(wire)); err == nil {
					t.Fatal("wrong key or direction")
				}
			}
			for i := range wire {
				b := bytes.Clone(wire)
				b[i] ^= 1
				if _, err = s.UnwrapInPlace(b); err == nil {
					t.Fatalf("accepted modified byte %d", i)
				}
				if _, err = s.UnwrapInPlace(bytes.Clone(wire[:i])); err == nil {
					t.Fatalf("accepted %d bytes", i)
				}
			}
			if _, err = c.WrapInPlace(wire, -1); err == nil {
				t.Fatal("negative length")
			}
			if _, err = c.WrapInto(wire, []byte{1, 2}); err == nil {
				t.Fatal("short dst")
			}
		})
	}
}

type sink struct {
	net.PacketConn
	sent      [][]byte
	failAfter int
}

func (s *sink) WriteTo(p []byte, _ net.Addr) (int, error) {
	if s.failAfter > 0 && len(s.sent) >= s.failAfter {
		return 0, io.ErrShortWrite
	}
	s.sent = append(s.sent, bytes.Clone(p))
	return len(p), nil
}

func TestVP8Frame(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		c, s := pair(t, VP8)
		c.seq = 0xffff
		c.picture = 0x7ffe
		out := &sink{}
		b := []byte{0}
		for i := range 4 {
			b[0] = byte(i)
			if _, err := c.WriteTo(out, b, nil); err != nil {
				t.Fatal(err)
			}
			if i == 0 && len(out.sent) != 1 {
				t.Fatal("first packet delayed")
			}
		}
		time.Sleep(frameInterval + time.Millisecond)
		synctest.Wait()
		if len(out.sent) != 4 {
			t.Fatalf("sent %d", len(out.sent))
		}
		for i, p := range out.sent {
			var pkt rtp.Packet
			if err := pkt.Unmarshal(p); err != nil {
				t.Fatal(err)
			}
			if pkt.PayloadType != ptVP8 || pkt.Marker != (i == 0 || i == 3) {
				t.Fatal("marker")
			}
			if pkt.SequenceNumber != []uint16{65535, 0, 1, 2}[i] {
				t.Fatal("sequence")
			}
			ts := pkt.Timestamp
			if i > 0 && ts-c.base != 1500 {
				t.Fatalf("timestamp delta %d", ts-c.base)
			}
			got, err := s.UnwrapInPlace(p)
			if err != nil || !bytes.Equal(got, []byte{byte(i)}) {
				t.Fatalf("packet %d: %v", i, err)
			}
			var vp8 codecs.VP8Packet
			payload, err := vp8.Unmarshal(p[nonceEnd : len(p)-c.tx.Overhead()])
			if err != nil || !bytes.Equal(payload, got) || (vp8.S == 1) != (i < 2) {
				t.Fatalf("descriptor %d: %v", i, err)
			}
			if vp8.I != 1 || vp8.PictureID != []uint16{32767, 0, 0, 0}[i] {
				t.Fatal("picture id")
			}
		}
	})
}

func TestStopFullFrame(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		c, _ := pair(t, VP8)
		out := &sink{}
		for range maxPackets + 1 {
			if _, err := c.WriteTo(out, []byte{1}, nil); err != nil {
				t.Fatal(err)
			}
		}
		done := make(chan error, 1)
		go func() {
			_, err := c.WriteTo(out, []byte{2}, nil)
			done <- err
		}()
		synctest.Wait()
		c.Stop()
		if err := <-done; !errors.Is(err, net.ErrClosed) {
			t.Fatalf("write: %v", err)
		}
		time.Sleep(frameInterval * 2)
		synctest.Wait()
		if len(out.sent) != 1 {
			t.Fatal("sent a cancelled frame")
		}
	})
}

func TestLossAndReordering(t *testing.T) {
	c, s := pair(t, VP8)
	var frames [4][]byte
	for i := range frames {
		frames[i] = make([]byte, c.MaxWire(1))
		if _, err := c.WrapInto(frames[i], []byte{byte(i)}); err != nil {
			t.Fatal(err)
		}
	}
	for _, i := range []int{3, 0, 2} {
		got, err := s.UnwrapInPlace(frames[i])
		if err != nil || !bytes.Equal(got, []byte{byte(i)}) { //nolint:gosec // i - номер пакета в кадре, меньше 256
			t.Fatalf("packet %d: %v", i, err)
		}
	}
}

func TestStopAndWriteError(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		c, s := pair(t, VP8)
		out := &sink{failAfter: 2}
		for _, p := range []*Conn{c, s} {
			for range 2 {
				if _, err := p.WriteTo(out, nil, nil); err != nil {
					t.Fatal(err)
				}
			}
		}
		c.Stop()

		time.Sleep(frameInterval + time.Millisecond)
		synctest.Wait()
		if _, err := c.WriteTo(out, nil, nil); !errors.Is(err, net.ErrClosed) {
			t.Fatal(err)
		}

		if _, err := s.WriteTo(out, nil, nil); !errors.Is(err, io.ErrShortWrite) {
			t.Fatal("lost write error")
		}
		if len(out.sent) != 2 {
			t.Fatal("late write")
		}
	})
}

func TestConcurrentWrites(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		c, s := pair(t, VP8)
		out := &sink{}
		var wg sync.WaitGroup
		for range 2*maxPackets + 1 {
			wg.Go(func() {
				if _, err := c.WriteTo(out, []byte{1}, nil); err != nil {
					t.Error(err)
				}
			})
		}
		wg.Wait()
		time.Sleep(frameInterval + time.Millisecond)
		synctest.Wait()
		if len(out.sent) != 2*maxPackets+1 {
			t.Fatal("frame limit")
		}
		seen := map[string]bool{}
		for _, p := range out.sent {
			nonce := string(p[rtpHdrLen:nonceEnd])
			if seen[nonce] {
				t.Fatal("duplicate nonce")
			}
			seen[nonce] = true
			if _, err := s.UnwrapInPlace(p); err != nil {
				t.Fatal(err)
			}
		}
	})
}
