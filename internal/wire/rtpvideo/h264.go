package rtpvideo

import "errors"

const (
	nalSlice = 1
	nalRef   = 0x40
	nalFUA   = 28
	fuStart  = 0x80
	fuEnd    = 0x40
)

// В FU-A нельзя выставлять S и E одновременно (RFC 6184, п. 5.8).
func putH264(buf []byte, first, last bool) {
	if first && last {
		buf[0] = nalRef | nalSlice
		return
	}
	buf[0], buf[1] = nalRef|nalFUA, nalSlice
	if first {
		buf[1] |= fuStart
	}
	if last {
		buf[1] |= fuEnd
	}
}

// Датаграммы расшифровываются независимо даже при потере начала кадра.
func unwrapH264(p []byte, marker bool) ([]byte, error) {
	if len(p) >= 1 && p[0] == nalRef|nalSlice && marker {
		return p[1:], nil
	}
	if len(p) < 2 || p[0] != nalRef|nalFUA || p[1]&^(fuStart|fuEnd) != nalSlice {
		return nil, errors.New("rtpvideo:invalid H.264 header")
	}
	end := p[1]&fuEnd != 0
	if end != marker || (end && p[1]&fuStart != 0) {
		return nil, errors.New("rtpvideo:invalid FU-A flags")
	}
	return p[2:], nil
}
