package app

import (
	"context"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/austinkregel/compute-agent/pkg/capability"
)

// What Sunshine answers on /serverinfo, cut short.
const sunshineAnswer = `<?xml version="1.0" encoding="utf-8"?>
<root status_code="200"><hostname>studio</hostname><appversion>7.1.431.-1</appversion><GfeVersion>3.23.0.74</GfeVersion><state>SUNSHINE_SERVER_FREE</state></root>`

func sunshineAt(t *testing.T, answer func(w http.ResponseWriter)) sunshineCap {
	t.Helper()
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/serverinfo" {
			http.NotFound(w, r)
			return
		}
		answer(w)
	}))
	t.Cleanup(server.Close)
	return sunshineCap{
		serverinfo: server.URL + "/serverinfo",
		port:       sunshinePort,
		serverURL:  "wss://control.example:9000/ws/agent",
		route:      func(string) (net.IP, error) { return net.ParseIP("192.168.1.20"), nil },
	}
}

func TestSunshineCap_Name(t *testing.T) {
	c := newSunshineCap("ws://127.0.0.1:9000")
	if c.Name() != "sunshine" || !c.Dynamic() {
		t.Errorf("name %q, dynamic %v", c.Name(), c.Dynamic())
	}
	if c.serverinfo != "http://127.0.0.1:47989/serverinfo" {
		t.Errorf("serverinfo %q", c.serverinfo)
	}
}

func TestSunshineCap_Answers(t *testing.T) {
	c := sunshineAt(t, func(w http.ResponseWriter) { w.Write([]byte(sunshineAnswer)) })
	info := c.Probe(context.Background())
	if info.State != capability.StateEnabled {
		t.Fatalf("state %q: %s", info.State, info.Detail)
	}
	want := map[string]any{"address": "192.168.1.20", "port": 47989, "hostname": "studio", "gamestreamVersion": "7.1.431.-1"}
	for k, v := range want {
		if info.Meta[k] != v {
			t.Errorf("meta[%q] = %v, want %v", k, info.Meta[k], v)
		}
	}
}

func TestSunshineCap_Unavailable(t *testing.T) {
	cases := map[string]struct {
		answer func(w http.ResponseWriter)
		detail string
	}{
		"an error":         {func(w http.ResponseWriter) { w.WriteHeader(http.StatusServiceUnavailable) }, "HTTP 503"},
		"something else":   {func(w http.ResponseWriter) { w.Write([]byte("<html>hello</html>")) }, "doesn't answer as Sunshine does"},
		"not XML":          {func(w http.ResponseWriter) { w.Write([]byte("hello")) }, "doesn't answer as Sunshine does"},
		"a refusal inside": {func(w http.ResponseWriter) { w.Write([]byte(`<root status_code="401"></root>`)) }, "status 401"},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			info := sunshineAt(t, tc.answer).Probe(context.Background())
			if info.State != capability.StateUnavailable || !strings.Contains(info.Detail, tc.detail) {
				t.Errorf("state %q, detail %q; want unavailable with %q", info.State, info.Detail, tc.detail)
			}
		})
	}

	t.Run("nothing listens", func(t *testing.T) {
		c := sunshineAt(t, func(w http.ResponseWriter) {})
		c.serverinfo = "http://127.0.0.1:1/serverinfo"
		info := c.Probe(context.Background())
		if info.State != capability.StateUnavailable || !strings.Contains(info.Detail, "nothing answers on port 47989") {
			t.Errorf("state %q, detail %q", info.State, info.Detail)
		}
	})

	t.Run("no address", func(t *testing.T) {
		c := sunshineAt(t, func(w http.ResponseWriter) { w.Write([]byte(sunshineAnswer)) })
		c.route = func(string) (net.IP, error) { return nil, errors.New("no route") }
		info := c.Probe(context.Background())
		if info.State != capability.StateUnavailable || !strings.Contains(info.Detail, "Sunshine answers, but") {
			t.Errorf("state %q, detail %q", info.State, info.Detail)
		}
	})
}

func TestRouteTo(t *testing.T) {
	if _, err := routeTo("ws://127.0.0.1:9000/ws/agent"); err == nil || !strings.Contains(err.Error(), "on this machine") {
		t.Errorf("a server on this machine: %v", err)
	}
	if _, err := routeTo("ftp://control.example/ws"); err == nil || !strings.Contains(err.Error(), "unknown scheme") {
		t.Errorf("an unknown scheme: %v", err)
	}
}
