package rtpvideo

import (
	"bytes"
	"testing"
	"testing/synctest"
	"time"

	"github.com/pion/rtp"
)

func TestH264Frame(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		c, s := pair(t, H264)
		out := &sink{}
		headers := [][]byte{{0x41}, {0x5c, 0x81}, {0x5c, 0x01}, {0x5c, 0x41}}
		for i := range headers {
			if _, err := c.WriteTo(out, []byte{byte(i)}, nil); err != nil {
				t.Fatal(err)
			}
		}
		time.Sleep(frameInterval + time.Millisecond)
		synctest.Wait()
		if len(out.sent) != len(headers) {
			t.Fatalf("sent %d", len(out.sent))
		}
		// Конец кадра принимаем раньше первого фрагмента.
		for _, i := range []int{0, 3, 1, 2} {
			p := out.sent[i]
			var pkt rtp.Packet
			if err := pkt.Unmarshal(p); err != nil {
				t.Fatal(err)
			}
			if pkt.PayloadType != 102 || pkt.Marker != (i == 0 || i == 3) {
				t.Fatalf("RTP header %d", i)
			}
			if i > 0 && pkt.Timestamp-c.base != 1500 {
				t.Fatalf("timestamp delta %d", pkt.Timestamp-c.base)
			}
			got, err := s.UnwrapInPlace(p)
			if err != nil || !bytes.Equal(got, []byte{byte(i)}) { //nolint:gosec // i - номер пакета в кадре, меньше 256
				t.Fatalf("packet %d: %v", i, err)
			}
			if !bytes.Equal(p[nonceEnd:len(p)-tagLen-1], headers[i]) {
				t.Fatalf("NAL header %d", i)
			}
		}
	})
}

func TestH264InvalidHeader(t *testing.T) {
	for _, tc := range []struct {
		payload []byte
		marker  bool
	}{
		{nil, true},
		{[]byte{0x41}, false},
		{[]byte{0x5c}, false},
		{[]byte{0x5c, 0xc1}, true},
		{[]byte{0x5c, 0x21}, false},
		{[]byte{0x5c, 0x01}, true},
		{[]byte{0x5c, 0x41}, false},
		{[]byte{0xdc, 0x01}, false},
	} {
		if _, err := unwrapH264(tc.payload, tc.marker); err == nil {
			t.Fatalf("accepted %x with marker=%v", tc.payload, tc.marker)
		}
	}
}

func TestVideoProfileKeys(t *testing.T) {
	vp8, _ := pair(t, VP8)
	_, h264 := pair(t, H264)
	buf := make([]byte, vp8.MaxWire(1))
	n, err := vp8.WrapInto(buf, []byte{1})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := h264.UnwrapInPlace(buf[:n]); err == nil {
		t.Fatal("H.264 accepted VP8")
	}
	if _, err := h264.rx.Open(nil, buf[rtpHdrLen:nonceEnd], buf[nonceEnd:n], buf[:nonceEnd]); err == nil {
		t.Fatal("identical keys for VP8 and H.264")
	}
}
