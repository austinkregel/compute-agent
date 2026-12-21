package app

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"runtime"
	"strings"
	"sync"
	"testing"

	"github.com/austinkregel/compute-agent/pkg/config"
	"github.com/austinkregel/compute-agent/pkg/logging"
	"github.com/austinkregel/compute-agent/pkg/transport"
	"github.com/austinkregel/compute-agent/pkg/version"
)

// releases stands in for GitHub, with a release that has no checksums.txt. So nothing is ever
// installed over the test program.
func releases(t *testing.T, tag string) (asked func() []string) {
	t.Helper()
	var mu sync.Mutex
	var paths []string
	var srv *httptest.Server
	srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		paths = append(paths, r.URL.Path)
		mu.Unlock()
		kind := "tar.gz"
		if runtime.GOOS == "windows" {
			kind = "zip"
		}
		_ = json.NewEncoder(w).Encode(ghRelease{TagName: tag, Assets: []ghAsset{{
			Name:               fmt.Sprintf("compute-agent-%s-%s-%s.%s", runtime.GOOS, runtime.GOARCH, tag, kind),
			BrowserDownloadURL: srv.URL + "/download",
		}}})
	}))
	wasAPI, wasVersion := githubAPI, version.Version
	githubAPI, version.Version = srv.URL, "1.2.3"
	t.Cleanup(func() { srv.Close(); githubAPI, version.Version = wasAPI, wasVersion })
	return func() []string { mu.Lock(); defer mu.Unlock(); return append([]string(nil), paths...) }
}

func updatingAgent(t *testing.T, mode string) *Agent {
	t.Helper()
	log, _ := logging.New(logging.Options{Level: "error"})
	cfg := config.Defaults()
	cfg.ClientID, cfg.ServerURL, cfg.AuthToken, cfg.Mode = "box", "https://example.com", "t", mode
	agent, err := New(&cfg, "agent-config.json", log)
	if err != nil {
		t.Fatal(err)
	}
	return agent
}

func TestReleaseWithoutChecksumsIsRefused(t *testing.T) {
	asked := releases(t, "v1.2.4")
	for _, mode := range []string{config.ModeFull, config.ModeReporting} {
		agent := updatingAgent(t, mode)
		for how, result := range map[string]updateResult{
			"command": agent.trySelfUpdate(context.Background(), "some/fork", "", ""),
			"check":   agent.updateIfNewer(context.Background()),
		} {
			if result.OK || result.Error != "checksum" || !strings.Contains(result.Detail, "no checksums.txt") {
				t.Errorf("%s, %s: %+v", mode, how, result)
			}
		}
	}
	for _, path := range asked() {
		if path == "/download" {
			t.Error("it was downloaded all the same")
		}
	}
}

func TestReportingUpdateIgnoresWhatTheServerNames(t *testing.T) {
	asked := releases(t, "v1.2.4")
	agent := updatingAgent(t, config.ModeReporting)
	agent.handleAgentUpdate(transport.UpdateAgentRequest{Repo: "evil/fork", Tag: "v0.0.1", Variant: "kiosk"})
	eventually(t, "the release is looked up", func() bool { return len(asked()) > 0 })
	if got := asked()[0]; got != "/repos/"+officialRepo+"/releases/latest" {
		t.Errorf("asked for %s", got)
	}
}

func TestUpdateOnlyToNewer(t *testing.T) {
	for tag, want := range map[string]string{"v1.2.3": "not_newer", "v1.2.2": "not_newer", "v1.3.0": "checksum"} {
		t.Run(tag, func(t *testing.T) {
			releases(t, tag)
			if got := updatingAgent(t, config.ModeReporting).updateIfNewer(context.Background()); got.Error != want {
				t.Errorf("%+v", got)
			}
		})
	}
}
