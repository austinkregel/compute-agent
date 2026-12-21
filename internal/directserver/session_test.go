package directserver

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
	"time"

	"nhooyr.io/websocket"
)

// client talks to a session over a real connection, without the sign-in before it.
type client struct {
	t    *testing.T
	conn *websocket.Conn
	ctx  context.Context
}

func connect(t *testing.T, roots ...string) *client {
	t.Helper()
	log, cfg := mustLog(t), baseDirectConfig(t)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		conn, err := websocket.Accept(w, r, nil)
		if err != nil {
			return
		}
		conn.SetReadLimit(readLimit)
		session, err := newSession(r.Context(), conn, cfg, log, roots, 100<<20)
		if err != nil {
			t.Errorf("newSession: %v", err)
			return
		}
		defer session.close()
		for {
			_, data, err := conn.Read(r.Context())
			if err != nil {
				return
			}
			var frame struct {
				Event string          `json:"event"`
				Data  json.RawMessage `json:"data"`
			}
			if json.Unmarshal(data, &frame) == nil {
				session.dispatch(frame.Event, frame.Data)
			}
		}
	}))
	t.Cleanup(server.Close)
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	t.Cleanup(cancel)
	conn, _, err := websocket.Dial(ctx, server.URL, nil)
	if err != nil {
		t.Fatal(err)
	}
	conn.SetReadLimit(readLimit)
	t.Cleanup(func() { conn.Close(websocket.StatusNormalClosure, "") })
	return &client{t, conn, ctx}
}

func (c *client) send(event string, data map[string]any) {
	c.t.Helper()
	data["requestId"] = "r1"
	frame, err := json.Marshal(map[string]any{"event": event, "data": data})
	if err != nil {
		c.t.Fatal(err)
	}
	if err := c.conn.Write(c.ctx, websocket.MessageText, frame); err != nil {
		c.t.Fatal(err)
	}
}

// answer waits for an event, which must be the next one.
func (c *client) answer(event string) map[string]any {
	c.t.Helper()
	_, data, err := c.conn.Read(c.ctx)
	if err != nil {
		c.t.Fatal(err)
	}
	var frame struct {
		Event string         `json:"event"`
		Data  map[string]any `json:"data"`
	}
	if err := json.Unmarshal(data, &frame); err != nil {
		c.t.Fatal(err)
	}
	if frame.Event != event || frame.Data["requestId"] != "r1" {
		c.t.Fatalf("got %s, want %s", data, event)
	}
	return frame.Data
}

func chunk(offset int, text string) map[string]any {
	return map[string]any{"offset": offset, "data": base64.StdEncoding.EncodeToString([]byte(text))}
}

func write(t *testing.T, path, text string) {
	t.Helper()
	if err := os.WriteFile(path, []byte(text), 0o644); err != nil {
		t.Fatal(err)
	}
}

func TestSession_PatchesAFileItRead(t *testing.T) {
	root := t.TempDir()
	path := filepath.Join(root, "notes.txt")
	write(t, path, "one two three")
	c := connect(t, root)

	// Reading a part and reading all of it tell the same version.
	c.send("file_get_request", map[string]any{"path": path, "offset": 4, "length": 3})
	c.answer("file_get_chunk")
	part := c.answer("file_get_result")
	c.send("file_get_request", map[string]any{"path": path})
	c.answer("file_get_chunk")
	whole := c.answer("file_get_result")
	version := part["version"]
	if version == "" || version == nil || whole["version"] != version {
		t.Fatalf("versions %v and %v", version, whole["version"])
	}

	edits := []map[string]any{{"offset": 4, "removeLen": 3, "insertLen": 3}, {"offset": 13, "insertLen": 5}}
	start := map[string]any{"path": path, "version": version, "edits": edits}
	c.send("file_patch_start", start)
	c.answer("file_patch_ready")
	c.send("file_patch_chunk", chunk(0, "TWO fo"))
	c.send("file_patch_chunk", chunk(6, "ur"))
	c.send("file_patch_finish", map[string]any{})
	after := c.answer("file_patch_result")
	if after["ok"] != true || after["size"] != 18.0 || after["version"] == version {
		t.Fatalf("%v", after)
	}
	if got, err := os.ReadFile(path); err != nil || string(got) != "one TWO three four" {
		t.Fatalf("%q %v", got, err)
	}

	// The version before that one is not there any more.
	c.send("file_patch_start", start)
	if got := c.answer("file_patch_result"); got["ok"] != false || got["errorCode"] != "stale" {
		t.Fatalf("%v", got)
	}

	// One answer to a chunk that can't be, and none to those after it.
	start["version"] = after["version"]
	c.send("file_patch_start", start)
	c.answer("file_patch_ready")
	c.send("file_patch_chunk", chunk(5, "x"))
	c.send("file_patch_chunk", chunk(6, "x"))
	if got := c.answer("file_patch_result"); got["ok"] != false || got["errorCode"] != "invalid" {
		t.Fatalf("%v", got)
	}
	c.send("file_patch_finish", map[string]any{})
	if got := c.answer("file_patch_result"); got["ok"] != false {
		t.Fatalf("%v", got)
	}
	if got, err := os.ReadFile(path); err != nil || string(got) != "one TWO three four" {
		t.Fatalf("%q %v", got, err)
	}
}

func TestSession_PatchesNothingOutsideOfItsRoots(t *testing.T) {
	top := t.TempDir()
	root, outside := filepath.Join(top, "root"), filepath.Join(top, "outside")
	for _, dir := range []string{root, outside} {
		if err := os.Mkdir(dir, 0o755); err != nil {
			t.Fatal(err)
		}
		write(t, filepath.Join(dir, "file"), "abc")
	}
	if err := os.Symlink(filepath.Join(outside, "file"), filepath.Join(root, "link")); err != nil {
		t.Skipf("no symbolic links here: %v", err)
	}
	if err := os.Symlink(root, filepath.Join(top, "linked-root")); err != nil {
		t.Fatal(err)
	}
	patch := func(c *client, path string) map[string]any {
		c.send("file_get_request", map[string]any{"path": path, "length": 1})
		c.conn.Read(c.ctx) // the text, or that it isn't allowed
		c.send("file_patch_start", map[string]any{
			"path": path, "version": "x", "force": true,
			"edits": []map[string]any{{"offset": 0, "removeLen": 1}},
		})
		for {
			_, data, err := c.conn.Read(c.ctx)
			if err != nil {
				t.Fatal(err)
			}
			var frame struct {
				Event string         `json:"event"`
				Data  map[string]any `json:"data"`
			}
			if err := json.Unmarshal(data, &frame); err != nil {
				t.Fatal(err)
			}
			if frame.Event == "file_patch_result" {
				return frame.Data
			}
		}
	}
	for _, path := range []string{filepath.Join(outside, "file"), filepath.Join(root, "link"), filepath.Join(root, "..", "outside", "file")} {
		if got := patch(connect(t, root), path); got["errorCode"] == "stale" || got["ok"] != false {
			t.Errorf("%s: %v", path, got)
		}
	}
	// These only fail because of the version, which is checked after the place.
	if got := patch(connect(t, root), filepath.Join(root, "file")); got["errorCode"] != "stale" {
		t.Errorf("inside: %v", got)
	}
	if got := patch(connect(t, filepath.Join(top, "linked-root")), filepath.Join(top, "linked-root", "file")); got["errorCode"] != "stale" {
		t.Errorf("a root behind a link: %v", got)
	}
}

func TestSession_UploadsAFileAndPatchesIt(t *testing.T) {
	root := t.TempDir()
	path := filepath.Join(root, "notes.txt")
	write(t, path, "as it was")
	if err := os.Chmod(path, 0o600); err != nil {
		t.Fatal(err)
	}
	c := connect(t, root)

	c.send("file_put_start", map[string]any{"path": path, "size": 7, "overwrite": true})
	if got := c.answer("file_put_result"); got["ok"] != true {
		t.Fatalf("start = %v", got)
	}
	c.send("file_put_chunk", chunk(0, "one "))
	c.send("file_put_finish", map[string]any{})
	if got := c.answer("file_put_result"); got["ok"] != false || got["errorCode"] != "invalid" {
		t.Fatalf("with a part missing: %v", got)
	}
	holds(t, path, "as it was")

	c.send("file_put_start", map[string]any{"path": path, "size": 7, "overwrite": true})
	c.answer("file_put_result")
	c.send("file_put_chunk", chunk(0, "one "))
	c.send("file_put_chunk", chunk(4, "two"))
	c.send("file_put_finish", map[string]any{})
	saved := c.answer("file_put_result")
	if saved["ok"] != true || saved["version"] == nil {
		t.Fatalf("finish = %v", saved)
	}
	holds(t, path, "one two")
	if info, err := os.Stat(path); err != nil || info.Mode() != 0o600 {
		t.Errorf("mode = %v, %v", info.Mode(), err)
	}

	// The version that an upload answers with is one to go on from.
	c.send("file_patch_start", map[string]any{
		"path": path, "version": saved["version"], "edits": []any{map[string]any{"offset": 7, "insertLen": 6}},
	})
	c.answer("file_patch_ready")
	c.send("file_patch_chunk", chunk(0, " three"))
	c.send("file_patch_finish", map[string]any{})
	if got := c.answer("file_patch_result"); got["ok"] != true {
		t.Fatalf("patch = %v", got)
	}
	holds(t, path, "one two three")
}

func TestSession_UploadsNothingOutsideOfItsRoots(t *testing.T) {
	root, outside := t.TempDir(), t.TempDir()
	secret := filepath.Join(outside, "secret")
	write(t, secret, "as it was")
	link := filepath.Join(root, "link")
	if err := os.Symlink(secret, link); err != nil {
		t.Skipf("no links here: %v", err)
	}
	c := connect(t, root)
	for _, path := range []string{secret, link, filepath.Join(outside, "new"), filepath.Join(root, "..", "new")} {
		c.send("file_put_start", map[string]any{"path": path, "size": 1, "overwrite": true, "force": true})
		if got := c.answer("file_put_result"); got["ok"] != false {
			t.Errorf("%s: %v", path, got)
		}
	}
	holds(t, secret, "as it was")
}

func TestSession_LeavesNothingBehindWhenItEnds(t *testing.T) {
	root := t.TempDir()
	c := connect(t, root)
	c.send("file_put_start", map[string]any{"path": filepath.Join(root, "new"), "size": 10})
	if got := c.answer("file_put_result"); got["ok"] != true {
		t.Fatalf("start = %v", got)
	}
	if names, err := os.ReadDir(root); err != nil || len(names) != 1 {
		t.Fatalf("while it is uploaded: %v, %v", names, err)
	}
	c.conn.Close(websocket.StatusNormalClosure, "")
	deadline := time.Now().Add(10 * time.Second)
	for {
		names, err := os.ReadDir(root)
		if err != nil {
			t.Fatal(err)
		}
		if len(names) == 0 {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("left behind: %v", names)
		}
		time.Sleep(10 * time.Millisecond)
	}
}

func holds(t *testing.T, path, want string) {
	t.Helper()
	got, err := os.ReadFile(path)
	if err != nil || string(got) != want {
		t.Fatalf("%s has %q, want %q: %v", path, got, want, err)
	}
}
