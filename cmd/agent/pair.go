package main

import (
	"bufio"
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/austinkregel/compute-agent/pkg/config"
	"github.com/austinkregel/compute-agent/pkg/deviceauth"
	"github.com/austinkregel/compute-agent/pkg/identity"
)

// What `pair` and `identity` exit with. README.md documents them.
const (
	exitOK          = 0
	exitLocal       = 1 // something on this machine is in the way
	exitUsage       = 2 // wrong arguments
	exitRefused     = 3 // the server said no
	exitUnreachable = 4 // the server couldn't be reached, or didn't answer
)

// failure is why a command ended. Kind is for programs: the server's word for a refusal, or
// "local", "usage", "unreachable".
type failure struct {
	Kind    string `json:"error"`
	Message string `json:"message"`
	exit    int
}

func (f *failure) Error() string { return f.Message }

func local(format string, args ...any) error {
	return &failure{"local", fmt.Sprintf(format, args...), exitLocal}
}

func usage(format string, args ...any) error {
	return &failure{"usage", fmt.Sprintf(format, args...), exitUsage}
}

func unreachable(format string, args ...any) error {
	return &failure{"unreachable", fmt.Sprintf(format, args...), exitUnreachable}
}

// report tells how a command ended: people on stderr, and programs, with --json, on stdout.
func report(name string, err error, asJSON bool, stdout, stderr io.Writer) int {
	if err == nil {
		return exitOK
	}
	var f *failure
	if !errors.As(err, &f) {
		f = &failure{"local", err.Error(), exitLocal}
	}
	fmt.Fprintf(stderr, "%s: %s\n", name, f.Message)
	if asJSON {
		_ = json.NewEncoder(stdout).Encode(f)
	}
	return f.exit
}

// parseMixed takes flags before, between and after the other arguments.
func parseMixed(fs *flag.FlagSet, args []string) ([]string, error) {
	var rest []string
	for {
		if err := fs.Parse(args); err != nil {
			return nil, err
		}
		if fs.NArg() == 0 {
			return rest, nil
		}
		rest = append(rest, fs.Arg(0))
		args = fs.Args()[1:]
	}
}

type pairOptions struct {
	server, code, codeFile, name, configPath string
	replace, json                            bool
}

func runPair(args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	var o pairOptions
	fs := flag.NewFlagSet("pair", flag.ContinueOnError)
	fs.SetOutput(stderr)
	fs.StringVar(&o.name, "name", "", "What the machine is called (default: clientId from the config, or else the host name)")
	fs.StringVar(&o.configPath, "config", config.DefaultPath(), "Path to agent-config.json, which is created if it isn't there")
	fs.StringVar(&o.codeFile, "code-file", "", "File to read the pairing code from, or - for stdin")
	fs.BoolVar(&o.replace, "replace", false, "Make a new identity although this machine has one")
	fs.BoolVar(&o.json, "json", false, "Print the result as JSON")
	fs.Usage = func() {
		fmt.Fprintln(stderr, "usage: compute-agent pair <server> [code] [--name N] [--config PATH] [--code-file PATH|-] [--replace] [--json]")
		fs.PrintDefaults()
	}
	rest, err := parseMixed(fs, args)
	if errors.Is(err, flag.ErrHelp) {
		return exitOK
	}
	switch {
	case err != nil:
		err = usage("%v", err)
	case len(rest) == 0:
		err = usage("which server? usage: compute-agent pair <server> [code]")
	case len(rest) > 2:
		err = usage("too many arguments: %q", rest[2:])
	case len(rest) == 2 && o.codeFile != "":
		err = usage("give the code as an argument or with --code-file, not both")
	}
	if err == nil {
		o.server = rest[0]
		if len(rest) == 2 {
			o.code = rest[1]
		}
		var id *identity.Identity
		var state string
		if id, state, err = pair(o, stdin, stderr); err == nil {
			announce(id, state, o.json, stdout, stderr)
		}
	}
	return report("pair", err, o.json, stdout, stderr)
}

func announce(id *identity.Identity, state string, asJSON bool, stdout, stderr io.Writer) {
	out := stdout
	if asJSON {
		_ = json.NewEncoder(stdout).Encode(map[string]string{"clientId": id.Name, "checkNumber": id.CheckNumber(), "state": state})
		out = stderr
	}
	fmt.Fprintf(out, "This machine is registered as %s.\n\n    Check number: %s\n\n", id.Name, id.CheckNumber())
	if state == deviceauth.StatePending {
		fmt.Fprintln(out, "An administrator has to approve it in the dashboard, which must show the same number.")
	}
	fmt.Fprintln(out, "Start the agent, or restart it if it is running.")
}

// pair registers this machine. Everything that can be wrong here is checked before the server is
// asked, because a code works only once.
func pair(o pairOptions, stdin io.Reader, stderr io.Writer) (*identity.Identity, string, error) {
	server, err := serverURL(o.server)
	if err != nil {
		return nil, "", err
	}
	path, err := filepath.Abs(o.configPath)
	if err != nil {
		return nil, "", local("%v", err)
	}
	cfg, err := config.Read(path)
	fresh := errors.Is(err, os.ErrNotExist)
	if fresh {
		cfg, err = config.ReadMissing(path)
	}
	if err != nil {
		return nil, "", local("%v", err)
	}
	old, err := identity.Load(cfg.IdentityFile)
	switch {
	case o.replace, errors.Is(err, os.ErrNotExist):
	case err != nil:
		return nil, "", local("%v", err)
	case old.Stage != identity.StageNew:
		return nil, "", local("this machine is registered already, as %s with %s. Use --replace to give it a new identity", old.Name, old.ServerURL)
	}
	name, err := machineName(o.name, cfg.ClientID)
	if err != nil {
		return nil, "", err
	}
	if env := os.Getenv("CLIENT_ID"); env != "" && env != name {
		return nil, "", local("CLIENT_ID in the environment says %q, which the agent would use instead of %q", env, name)
	}
	if err := writable(path, cfg.IdentityFile); err != nil {
		return nil, "", err
	}

	code, err := pairingCode(o, stdin, stderr)
	if err != nil {
		return nil, "", err
	}
	id, err := identity.New(name, server)
	if err != nil {
		return nil, "", local("%v", err)
	}
	request, err := deviceauth.NewRegistration(id.Key, name, code, time.Now())
	if err != nil {
		return nil, "", local("%v", err)
	}
	if cfg.Transport.SkipTLSVerify {
		fmt.Fprintln(stderr, "warning: transport.skipTlsVerify is on, so only the check number shows that this is the right server")
	}
	answer, err := register(server, request, cfg.Transport.SkipTLSVerify)
	if err != nil {
		return nil, "", err
	}
	if id, err = id.Accept(answer); err != nil {
		return nil, "", local("the server registered this machine, but its answer is no good: %v. Remove %s in the dashboard and pair again", err, name)
	}

	// The identity goes first: the config can be mended by hand.
	if err := id.Save(cfg.IdentityFile, path); err != nil {
		return nil, "", local("the server registered this machine, but: %v. Remove %s in the dashboard and pair again", err, name)
	}
	state := identity.State{Name: name, State: answer.State, At: time.Now().UnixMilli()}
	if err := state.Save(identity.StatePath(cfg.IdentityFile), path); err != nil {
		return nil, "", local("this machine is registered, but its state couldn't be stored: %v", err)
	}
	if err := config.SetServer(path, name, server); err != nil {
		return nil, "", local("this machine is registered (check number %s), but the config couldn't be changed: %v. Put \"clientId\": %q and \"serverUrl\": %q into %s and take authToken out",
			id.CheckNumber(), err, name, server, path)
	}
	return id, answer.State, nil
}

// serverURL reads the server's address. Without TLS only this machine itself is taken: anybody
// between could pose as the server.
func serverURL(text string) (string, error) {
	if !strings.Contains(text, "://") {
		text = "https://" + text
	}
	u, err := url.Parse(text)
	if err != nil || u.Hostname() == "" {
		return "", usage("%q is not a server's address, such as https://example.com", text)
	}
	if u.User != nil || u.RawQuery != "" || u.Fragment != "" {
		return "", usage("the server's address %q has more in it than a host and a port", u.Redacted())
	}
	switch u.Scheme {
	case "https", "wss":
		u.Scheme = "https"
	case "http", "ws":
		ip := net.ParseIP(u.Hostname())
		if u.Hostname() != "localhost" && (ip == nil || !ip.IsLoopback()) {
			return "", usage("the server's address has to start with https://")
		}
		u.Scheme = "http"
	default:
		return "", usage("the server's address has to start with https://")
	}
	// The agent has its own path (transport.path).
	return u.Scheme + "://" + u.Host, nil
}

func machineName(asked, configured string) (string, error) {
	for _, name := range []string{asked, configured} {
		if name == "" {
			continue
		}
		if err := deviceauth.CheckName(name); err != nil {
			return "", local("%q can't be a machine's name: it takes 1 to 128 letters, digits, dots, dashes and underscores. Give another one with --name", name)
		}
		return name, nil
	}
	host, err := os.Hostname()
	if err != nil {
		return "", local("this machine's name isn't known: %v. Give one with --name", err)
	}
	name := fitName(host)
	if deviceauth.CheckName(name) != nil {
		return "", local("no name can be made from the host name %q. Give one with --name", host)
	}
	return name, nil
}

// fitName makes a host name one that deviceauth.CheckName takes: what it doesn't becomes a dash.
func fitName(host string) string {
	var out strings.Builder
	for _, c := range host {
		if deviceauth.CheckName(string(c)) != nil {
			c = '-'
		}
		if out.Len() < 128 {
			out.WriteRune(c)
		}
	}
	return strings.Trim(out.String(), "-")
}

// writable makes sure that what the server answers can be stored.
func writable(configPath, identityPath string) error {
	for _, dir := range []string{filepath.Dir(configPath), filepath.Dir(identityPath)} {
		if err := os.MkdirAll(dir, 0o755); err != nil {
			return local("%v", err)
		}
		probe, err := os.CreateTemp(dir, ".pair-*")
		if err != nil {
			return local("can't write to the folder %s: %v", dir, err)
		}
		probe.Close()
		if err := os.Remove(probe.Name()); err != nil {
			return local("%v", err)
		}
	}
	file, err := os.OpenFile(configPath, os.O_WRONLY, 0)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return local("can't change the config: %v", err)
	}
	return file.Close()
}

func pairingCode(o pairOptions, stdin io.Reader, stderr io.Writer) (string, error) {
	typed := o.code
	const most = 1 << 10
	switch {
	case typed != "":
	case o.codeFile == "-":
		raw, err := io.ReadAll(io.LimitReader(stdin, most))
		if err != nil {
			return "", local("read the pairing code: %v", err)
		}
		typed = string(raw)
	case o.codeFile != "":
		file, err := os.Open(o.codeFile)
		if err != nil {
			return "", local("read the pairing code: %v", err)
		}
		defer file.Close()
		raw, err := io.ReadAll(io.LimitReader(file, most))
		if err != nil {
			return "", local("read the pairing code: %v", err)
		}
		typed = string(raw)
	default:
		fmt.Fprint(stderr, "Pairing code from the dashboard: ")
		line, err := bufio.NewReader(io.LimitReader(stdin, most)).ReadString('\n')
		if err != nil && !errors.Is(err, io.EOF) {
			return "", local("read the pairing code: %v", err)
		}
		typed = line
	}
	code, err := deviceauth.NormalizeCode(strings.TrimSpace(typed))
	if err != nil {
		return "", local("that is not a pairing code: it has ten letters and digits, such as ABCDE-FGHJK")
	}
	return code, nil
}

func register(server string, request deviceauth.Registration, skipTLSVerify bool) (deviceauth.Registered, error) {
	var answer deviceauth.Registered
	body, err := json.Marshal(request)
	if err != nil {
		return answer, local("%v", err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, server+"/api/devices/register", bytes.NewReader(body))
	if err != nil {
		return answer, local("%v", err)
	}
	req.Header.Set("Content-Type", "application/json")
	transport := http.DefaultTransport.(*http.Transport).Clone()
	if skipTLSVerify {
		transport.TLSClientConfig = &tls.Config{InsecureSkipVerify: true} // #nosec G402
	}
	client := &http.Client{
		Transport: transport,
		// The code must not go anywhere else.
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
	const lost = "If the dashboard lists %s by now, remove it there and pair again with a new code"
	resp, err := client.Do(req)
	if err != nil {
		return answer, unreachable("%s doesn't answer: %v. "+lost, server, err, request.Name)
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, 64<<10))
	if err != nil {
		return answer, unreachable("the server's answer was cut off: %v. "+lost, err, request.Name)
	}
	if resp.StatusCode == http.StatusOK || resp.StatusCode == http.StatusCreated {
		if err := json.Unmarshal(raw, &answer); err != nil {
			return answer, &failure{"bad_answer", fmt.Sprintf("%s answers, but not as a control plane does: %v", server, err), exitRefused}
		}
		return answer, nil
	}
	return answer, refusal(server, request.Name, resp, raw)
}

// refusal puts the server's answer into words.
func refusal(server, name string, resp *http.Response, raw []byte) error {
	var said struct {
		Error string `json:"error"`
	}
	_ = json.Unmarshal(raw, &said) // whatever isn't JSON has no word for it
	refused := func(format string, args ...any) error {
		kind := said.Error
		if kind == "" {
			kind = fmt.Sprintf("http_%d", resp.StatusCode)
		}
		return &failure{kind, fmt.Sprintf(format, args...), exitRefused}
	}
	switch {
	case said.Error == "bad_code":
		return refused("the pairing code is wrong, was used already, or is older than 10 minutes. Ask for a new one in the dashboard")
	case said.Error == "bad_request":
		if theirs, err := http.ParseTime(resp.Header.Get("Date")); err == nil {
			if off := time.Since(theirs).Round(time.Second); off.Abs() > deviceauth.MaxClockSkew {
				return refused("the server refuses the request, and this machine's clock is %s off from the server's. Set it and try again", off.Abs())
			}
		}
		return refused("the server refuses the request as malformed. Check this machine's clock, and that agent and server are up to date")
	case said.Error == "name_taken":
		return refused("a machine called %s is registered already. Choose another name with --name, or remove that machine in the dashboard first. The code is still good", name)
	case said.Error == "rate_limited", resp.StatusCode == http.StatusTooManyRequests:
		if after := resp.Header.Get("Retry-After"); after != "" {
			return refused("there were too many attempts. The server says to wait (Retry-After: %.40q)", after)
		}
		return refused("there were too many attempts. Wait a while")
	case resp.StatusCode == http.StatusNotFound:
		return refused("%s doesn't know about pairing. Is it the control plane, and up to date?", server)
	case resp.StatusCode == http.StatusBadGateway, resp.StatusCode == http.StatusServiceUnavailable, resp.StatusCode == http.StatusGatewayTimeout:
		return unreachable("something in front of the control plane answers (HTTP %d), but it doesn't", resp.StatusCode)
	case resp.StatusCode >= 300 && resp.StatusCode < 400:
		return refused("%s sends on to %.200q. Use the address of the control plane itself", server, resp.Header.Get("Location"))
	}
	return refused("the server refuses with HTTP %d %.200q", resp.StatusCode, said.Error)
}

// runIdentity shows which machine this is, without anything secret.
func runIdentity(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("identity", flag.ContinueOnError)
	fs.SetOutput(stderr)
	configPath := fs.String("config", config.DefaultPath(), "Path to agent-config.json")
	asJSON := fs.Bool("json", false, "Print the result as JSON")
	rest, err := parseMixed(fs, args)
	if errors.Is(err, flag.ErrHelp) {
		return exitOK
	}
	if err != nil {
		err = usage("%v", err)
	} else if len(rest) > 0 {
		err = usage("too many arguments: %q", rest)
	} else {
		err = showIdentity(*configPath, *asJSON, stdout)
	}
	return report("identity", err, *asJSON, stdout, stderr)
}

func showIdentity(configPath string, asJSON bool, stdout io.Writer) error {
	path, err := filepath.Abs(configPath)
	if err != nil {
		return local("%v", err)
	}
	cfg, err := config.Read(path)
	if err != nil {
		return local("%v", err)
	}
	id, err := identity.Load(cfg.IdentityFile)
	if errors.Is(err, os.ErrNotExist) {
		return local("this machine has no identity yet: run `compute-agent pair <server>`")
	}
	if err != nil {
		return local("%v", err)
	}
	shown := struct {
		Name        string `json:"clientId"`
		Fingerprint string `json:"fingerprint"`
		CheckNumber string `json:"checkNumber,omitempty"`
		Registered  bool   `json:"registered"`
	}{id.Name, deviceauth.Fingerprint(id.Public()), id.CheckNumber(), id.Stage == identity.StageRegistered}
	if asJSON {
		return json.NewEncoder(stdout).Encode(shown)
	}
	number := shown.CheckNumber
	if number == "" {
		number = "not known"
	}
	fmt.Fprintf(stdout, "Name:         %s\nFingerprint:  %s\nCheck number: %s\nRegistered:   %t\n", shown.Name, shown.Fingerprint, number, shown.Registered)
	return nil
}
