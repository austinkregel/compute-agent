package terminal

import (
	"sync"
	"unicode/utf8"
)

// history is the latest output of a terminal. Writing never waits for a reader.
type history struct {
	mu      sync.Mutex
	changed chan struct{} // closed, and replaced, at each change
	data    []byte
	end     int64 // offset of the end of data
	limit   int
	ended   *ended
}

func newHistory(limit int) *history {
	return &history{changed: make(chan struct{}), limit: limit}
}

func (h *history) notify() {
	close(h.changed)
	h.changed = make(chan struct{})
}

func (h *history) write(b []byte) {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.data = append(h.data, b...)
	h.end += int64(len(b))
	// Forget in large steps, not at every write.
	if len(h.data) > 2*h.limit {
		h.data = append([]byte(nil), h.data[len(h.data)-h.limit:]...)
	}
	h.notify()
}

func (h *history) finish(e ended) {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.ended = &e
	h.notify()
}

// from returns where output can be had from, for someone who has it up to offset, and how
// far it goes by now. The start is later than offset when that part is forgotten, and 0
// when offset was never reached.
func (h *history) from(offset int64) (at, end int64) {
	h.mu.Lock()
	defer h.mu.Unlock()
	start := h.end - int64(len(h.data))
	switch {
	case offset < 0 || offset > h.end:
		offset = 0
		fallthrough
	case offset < start:
		if start == 0 {
			return 0, h.end
		}
		// The oldest byte kept can be inside a character.
		for i := 0; i < utf8.UTFMax && i < len(h.data); i++ {
			if utf8.RuneStart(h.data[i]) {
				return start + int64(i), h.end
			}
		}
		return start, h.end
	}
	return offset, h.end
}

// read returns up to limit bytes after offset. With nothing to return it gives the channel
// that tells of a change, or how the terminal ended. ok is false when offset is forgotten.
func (h *history) read(offset int64, limit int) (out []byte, wait <-chan struct{}, e *ended, ok bool) {
	h.mu.Lock()
	defer h.mu.Unlock()
	start := h.end - int64(len(h.data))
	if offset < start {
		return nil, nil, nil, false
	}
	rest := h.data[offset-start:]
	if len(rest) > limit {
		rest = rest[:limit]
	}
	whole := wholeCharacters(rest)
	if len(whole) == 0 && h.ended != nil {
		whole = rest // the rest of the character isn't coming
	}
	if len(whole) > 0 {
		return append([]byte(nil), whole...), nil, nil, true
	}
	return nil, h.changed, h.ended, true
}

// wholeCharacters leaves out a UTF-8 character that has only begun at the end of b. Output
// travels in JSON strings, which would spoil both halves of a character cut in two.
func wholeCharacters(b []byte) []byte {
	for i := 1; i < utf8.UTFMax && i <= len(b); i++ {
		at := len(b) - i
		if utf8.RuneStart(b[at]) {
			if !utf8.FullRune(b[at:]) {
				return b[:at]
			}
			break
		}
	}
	return b
}
