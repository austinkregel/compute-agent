package terminal

import (
	"strings"
	"testing"
)

func readAll(t *testing.T, h *history, at int64, limit int) string {
	t.Helper()
	var all strings.Builder
	for {
		out, _, _, ok := h.read(at, limit)
		if !ok {
			t.Fatalf("offset %d is forgotten", at)
		}
		if len(out) == 0 {
			return all.String()
		}
		if strings.ToValidUTF8(string(out), "") != string(out) {
			t.Fatalf("%q is not whole characters", out)
		}
		all.Write(out)
		at += int64(len(out))
	}
}

func TestHistory_KeepsCharactersWhole(t *testing.T) {
	text := "x" + strings.Repeat("é│🌞", 50)
	for limit := 4; limit < 20; limit++ {
		h := newHistory(1 << 20)
		for i := range len(text) {
			h.write([]byte{text[i]}) // as a program might print it
		}
		if got := readAll(t, h, 0, limit); got != text {
			t.Fatalf("limit %d: got %q", limit, got)
		}
	}

	h := newHistory(100)
	h.write([]byte("a\xe2\x94"))
	if out, wait, _, _ := h.read(1, 10); len(out) > 0 || wait == nil {
		t.Errorf("half a character was sent: %q", out)
	}
	h.write([]byte("\x82"))
	if out, _, _, _ := h.read(1, 10); string(out) != "│" {
		t.Errorf("got %q", out)
	}
	h.write([]byte("\xe2"))
	h.finish(ended{})
	if out, _, _, _ := h.read(4, 10); string(out) != "\xe2" {
		t.Errorf("the last byte was kept back: %q", out)
	}
	if _, _, e, _ := h.read(5, 10); e == nil {
		t.Error("it did not tell that it ended")
	}
}

func TestHistory_ForgetsTheOldest(t *testing.T) {
	h := newHistory(100)
	for range 100 {
		h.write([]byte("🌞🌞🌞")) // 1200 bytes in all
	}
	if len(h.data) < 100 || len(h.data) > 212 {
		t.Fatalf("remembers %d bytes", len(h.data))
	}
	if _, _, _, ok := h.read(0, 10); ok {
		t.Error("read what was forgotten")
	}
	at, end := h.from(0)
	if at == 0 || at%4 != 0 || end != 1200 {
		t.Errorf("goes on at %d to %d, or inside a character", at, end)
	}
	if got := readAll(t, h, at, 50); got != strings.Repeat("🌞", int(1200-at)/4) {
		t.Errorf("got %q", got)
	}
	// Someone up to date goes on where they were; an impossible offset starts over.
	if got, end := h.from(1196); got != 1196 || end != 1200 {
		t.Errorf("from(1196) = %d, %d", got, end)
	}
	if got, _ := h.from(5000); got != at {
		t.Errorf("from(5000) = %d, want %d", got, at)
	}
}
