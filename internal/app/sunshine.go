package app

import (
	"context"
	"encoding/xml"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"time"

	"github.com/austinkregel/compute-agent/pkg/capability"
)

// sunshinePort is the HTTP port of Sunshine's GameStream service, where clients ask for its
// serverinfo; Moonlight takes it as -port.
const sunshinePort = 47989

// sunshineAnswersWithin bounds each probe: it runs on every telemetry tick.
const sunshineAnswersWithin = 2 * time.Second

// sunshineCap tells whether Sunshine, the game-streaming host, answers on this machine, and
// where a client on the network reaches it: at the address this machine reaches its control
// plane from, on Sunshine's HTTP port. A client then needs no address typed in.
type sunshineCap struct {
	// Where Sunshine answers on this machine.
	serverinfo string
	port       int
	serverURL  string
	// The address this machine sends from to reach serverURL.
	route func(serverURL string) (net.IP, error)
}

func newSunshineCap(serverURL string) sunshineCap {
	return sunshineCap{
		serverinfo: fmt.Sprintf("http://127.0.0.1:%d/serverinfo", sunshinePort),
		port:       sunshinePort,
		serverURL:  serverURL,
		route:      routeTo,
	}
}

func (sunshineCap) Name() string  { return "sunshine" }
func (sunshineCap) Dynamic() bool { return true } // it can be started and stopped at any time

func (s sunshineCap) Probe(ctx context.Context) capability.Info {
	info, err := s.ask(ctx)
	if err != nil {
		return capability.Info{State: capability.StateUnavailable, Detail: err.Error()}
	}
	address, err := s.route(s.serverURL)
	if err != nil {
		return capability.Info{State: capability.StateUnavailable, Detail: "Sunshine answers, but this machine's address isn't known: " + err.Error()}
	}
	return capability.Info{
		State: capability.StateEnabled,
		Meta: map[string]any{
			"address":  address.String(),
			"port":     s.port,
			"hostname": info.Hostname,
			// The GameStream version it answers as (7.1.431.-1), not Sunshine's own.
			"gamestreamVersion": info.AppVersion,
		},
	}
}

// serverinfo is the part of Sunshine's answer that is reported.
type serverinfo struct {
	StatusCode int    `xml:"status_code,attr"`
	Hostname   string `xml:"hostname"`
	AppVersion string `xml:"appversion"`
}

func (s sunshineCap) ask(ctx context.Context) (serverinfo, error) {
	ctx, cancel := context.WithTimeout(ctx, sunshineAnswersWithin)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, s.serverinfo, nil)
	if err != nil {
		return serverinfo{}, err
	}
	// Straight to this machine, never through a proxy from the environment.
	client := &http.Client{Transport: &http.Transport{Proxy: nil}}
	resp, err := client.Do(req)
	if err != nil {
		return serverinfo{}, fmt.Errorf("nothing answers on port %d: %w", s.port, err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return serverinfo{}, fmt.Errorf("port %d answers with HTTP %d", s.port, resp.StatusCode)
	}
	var info serverinfo
	if err := xml.NewDecoder(io.LimitReader(resp.Body, 64<<10)).Decode(&info); err != nil {
		return serverinfo{}, fmt.Errorf("port %d doesn't answer as Sunshine does: %w", s.port, err)
	}
	if info.StatusCode != http.StatusOK || info.AppVersion == "" {
		return serverinfo{}, fmt.Errorf("port %d doesn't answer as Sunshine does (status %d, version %q)", s.port, info.StatusCode, info.AppVersion)
	}
	return info, nil
}

// routeTo is the address this machine sends from to reach the control plane. Connecting a UDP
// socket only picks the route; nothing is sent. Clients on the same network reach this machine
// there. A loopback address is refused: the control plane is on this machine, so it says
// nothing about the network.
func routeTo(serverURL string) (net.IP, error) {
	u, err := url.Parse(serverURL)
	if err != nil {
		return nil, fmt.Errorf("the server's address %q: %w", serverURL, err)
	}
	port := u.Port()
	if port == "" {
		switch u.Scheme {
		case "wss", "https":
			port = "443"
		case "ws", "http":
			port = "80"
		default:
			return nil, fmt.Errorf("the server's address %q has no port and an unknown scheme", serverURL)
		}
	}
	conn, err := net.Dial("udp", net.JoinHostPort(u.Hostname(), port))
	if err != nil {
		return nil, fmt.Errorf("no route to the server: %w", err)
	}
	defer conn.Close()
	ip := conn.LocalAddr().(*net.UDPAddr).IP
	if ip.IsLoopback() {
		return nil, fmt.Errorf("the server is on this machine, so the address others reach it at isn't known")
	}
	return ip, nil
}
