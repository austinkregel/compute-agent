# Compute Agent

The Go agent that runs on managed machines. It keeps an outbound WebSocket connection to the control plane, so the machine stays reachable behind NAT. It is a single binary for Linux (amd64/arm64/armv7), macOS (amd64/arm64), Windows (amd64) and Android (arm64).

## Features

- Outbound WebSocket connection to `/ws/agent`. Each machine has a key of its own that an administrator approves (see [Registering a machine](#registering-a-machine)). Commands from the control plane are signed, and signature verification cannot be disabled.
- A [reporting mode](#reporting-mode) for machines that only send metrics.
- Telemetry: CPU, memory, load, disks, network, battery, thermal, and OS update status.
- Remote shell (PTY on Unix, pipes on Windows) and allow-listed command execution.
- Login terminals on Linux and macOS that keep running when the agent, its supervisor, Docker or the control plane restarts (see [Login terminals](#login-terminals)).
- Directory browsing (local, SSH, SMB), file transfer and management, and log tailing.
- GitHub SSH key sync into `authorized_keys`.
- Optional kiosk display, direct mode (an inbound listener for a trusted IDE client), and SMS bridging on Android.
- Self-update from GitHub releases.

See [`ADMIN_REQUIREMENTS.md`](ADMIN_REQUIREMENTS.md) for the privileges each feature needs and the guards on command execution.

## Building

```bash
make build          # builds ./dist/compute-agent with kiosk support (CGO_ENABLED=1)
make build-headless # builds ./dist/compute-agent without kiosk (CGO_ENABLED=0)
make build-all      # cross-compiles headless binaries for all supported targets
make build-android  # android/arm64 for phone-class agents (needs NDK; see below)
```

Building needs Go 1.24 or newer. Build flags are configured in `Makefile`, and `make test` runs the tests with `CGO_ENABLED=0`. Run these commands from this directory.

### Android (phone-class agents)

`build-android` is the one target that needs CGO and a cross-compiler, so it is
not part of `build-all`. Install the NDK once:

```bash
../app/setup-android-sdk.sh --with-ndk
```

CGO is needed for **DNS**, not for the kiosk WebView. With `CGO_ENABLED=0` Go
uses its pure resolver, which reads `/etc/resolv.conf` — a file Android has no
equivalent of. The agent then falls back to `127.0.0.1:53`, nothing is
listening there, and every hostname lookup fails with
`connection refused`. Building `GOOS=android` against the NDK links bionic's
resolver, which queries netd and so honours the device's real DNS, including
Wi-Fi, cellular, VPN and Private DNS.

Because `GOOS=android` also satisfies Go's `linux` build tag, the GTK WebView
files in `internal/kiosk` carry explicit `!android` guards; the kiosk stub is
used on Android instead.

The usual way to run the agent on a phone is through the companion app, which packages the `build-android` binary inside the APK and supervises it (see `app/README.md`, next to this directory in the full Compute Agent checkout). For testing without the app, you can run the binary over `adb` from `/data/local/tmp`, without root:

```bash
adb push dist/compute-agent-android-arm64 /data/local/tmp/compute-agent/compute-agent
adb shell chmod 755 /data/local/tmp/compute-agent/compute-agent
adb push agent-config.json /data/local/tmp/compute-agent/agent-config.json
adb shell chmod 600 /data/local/tmp/compute-agent/agent-config.json
adb shell 'cd /data/local/tmp/compute-agent && \
  setsid ./compute-agent --config ./agent-config.json </dev/null >runtime.log 2>&1 &'
```

Set `telephony.enabled` plus the `companionToken` shown by the companion app
to expose the phone's SMS to the control plane.

Battery and thermal telemetry come from the companion app rather than sysfs.
`battery_android.go` and `thermal_android.go` replace the sysfs collectors
(which are excluded from the build via `linux && !android`) and read through
`telemetry.SetHostProvider`, wired to the companion in `internal/app`.
This is not a fallback: an app-uid process cannot open `/sys/class/power_supply`
or `/sys/class/thermal` on a stock device at all, so the companion is the only
path to that data — and it yields more than sysfs would, including charge
cycle count.

## Release Artifacts

Pushing a `v*` tag publishes a GitHub release. Each binary is archived as `<name>-<tag>.tar.gz` (`.zip` on Windows), with a `checksums.txt` alongside. The release also carries `backup-agent-*` copies so that agents installed before the rename can still self-update.

Most platforms have two variants:

- **Headless**: For servers, VMs, containers, and headless environments. Built with `CGO_ENABLED=0` (no GUI dependencies).
- **Kiosk**: For desktop/display machines with kiosk mode support. Built with `CGO_ENABLED=1` (requires GUI libraries).

### Linux

| Architecture | Headless | Kiosk |
| --- | --- | --- |
| x86_64 (amd64) | `compute-agent-linux-amd64` | `compute-agent-linux-amd64-kiosk` |
| ARM64 | `compute-agent-linux-arm64` | `compute-agent-linux-arm64-kiosk` |
| ARM (32-bit) | `compute-agent-linux-arm` | _(build locally)_ |

**Kiosk runtime requirements**:
```bash
# Ubuntu 22.04+ / Debian 12+
sudo apt install libgtk-3-0 libwebkit2gtk-4.1-0

# Ubuntu 20.04 / Debian 11 (requires special build, see below)
sudo apt install libgtk-3-0 libwebkit2gtk-4.0-37
```

> **Note**: The prebuilt kiosk binaries are compiled against webkit2gtk-4.1 (Ubuntu 22.04+).
> For older distros with webkit2gtk-4.0, you need to build locally with `make build-kiosk-gtk40`.

### macOS

| Architecture | Headless | Kiosk |
| --- | --- | --- |
| Intel (amd64) | `compute-agent-darwin-amd64` | `compute-agent-darwin-amd64-kiosk` |
| Apple Silicon (arm64) | `compute-agent-darwin-arm64` | `compute-agent-darwin-arm64-kiosk` |

No additional runtime requirements (WebKit is included with macOS).

### Windows

| Architecture | Headless | Kiosk |
| --- | --- | --- |
| x86_64 (amd64) | `compute-agent-windows-amd64.exe` | `compute-agent-windows-amd64-kiosk.exe` |

**Kiosk runtime requirements**: Microsoft Edge (included with Windows 10/11) or Google Chrome.

### Android

`compute-agent-android-arm64` (headless only).

## Configuration

The agent reads a JSON config file: `./agent-config.json` by default, or the path given by `--config` or `CLIENT_CONFIG_PATH`. `clientId` and `serverUrl` are required, and `compute-agent pair` writes them. Everything else has a default.

```json
{
  "clientId": "your-computer-hostname",
  "serverUrl": "wss://example.com:8443",
  "statsIntervalSec": 60,
  "admin": {
    "enableShell": true,
    "allowedCommands": ["uptime", "echo", "df -h"],
    "maxConcurrent": 2,
    "defaultTimeoutSec": 30
  },
  "dirBrowse": {
    "allowedRoots": ["/srv"],
    "sshHostKeyPolicy": "known_hosts",
    "smbProfiles": {
      "nas": {
        "username": "backup",
        "password": "REDACTED",
        "domain": "WORKGROUP"
      }
    }
  }
}
```

The agent always connects to `transport.path` (default `/ws/agent`), replacing any path in `serverUrl`.

| Section | Purpose (defaults) |
| --- | --- |
| `identityFile` | This machine's key (`identity.json`). A relative path counts from the config file's folder |
| `mode` | `full`, or `reporting` for [metrics only](#reporting-mode) (`full`) |
| `authToken` | Only for machines from before they had keys, see [Machines with the shared secret](#machines-with-the-shared-secret) |
| `statsIntervalSec`, `heartbeatIntervalSec`, `pongTimeoutSec` | Timing (`60`, `20`, `90`) |
| `statsIntervalBatterySec` | Used instead of `statsIntervalSec` while the machine runs on battery; `0` is the same interval (`0`). Known on Linux, Windows and Android |
| `updateCheckEnabled`, `updateCheckIntervalHours` | OS update checks (`true`, `12`). In reporting mode the interval is also that of looking for a newer agent |
| `admin` | Command execution and shell guards; shell is off and the allow list is empty, which denies everything. See [`ADMIN_REQUIREMENTS.md`](ADMIN_REQUIREMENTS.md) |
| `transport` | `path`, `skipTlsVerify`, `maxClockSkewSec` (`/ws/agent`, `false`, `300`) |
| `logging` | `file`, `level` (`./agent.log`, `info`) |
| `shell` | `command`, `args`, `idleTimeoutSec` (`/bin/bash -l`, or `cmd.exe /Q` on Windows; `60`), and `login`, `passwordless` for [login terminals](#login-terminals) (`true`, none) |
| `dirBrowse` | Browse roots and SSH/SMB settings. Empty `allowedRoots` leaves listing unrestricted |
| `alerts` | Machine alerts: kernel log events (scanned on Linux only) and the agent's own `config` alerts. `enabled` (Linux only by default) and `categories` (empty means all) govern both. A category is one of `kernel_panic`, `oom`, `memory`, `hardware`, `segfault`, `disk_io`, `driver`, `thermal`, `watchdog`, `network`, `config` (`AllCategories` in `pkg/sysalerts/patterns.go`), in any case |
| `connectivity` | DNS and TCP liveness probes |
| `openHardwareMonitorPort` | Windows thermal source (`8085`) |
| `kiosk` | See [Kiosk Mode](#kiosk-mode) |
| `directMode` | See [Direct mode](#direct-mode) |
| `telephony` | Android companion bridge: `enabled`, `companionAddr`, `companionToken` |

The full set of fields is in [`pkg/config/config.go`](pkg/config/config.go).

Only a key missing from the file takes its default. A value the file sets,
including `[]`, `""`, `0` and `false`, is used as written. A value the agent
cannot run on is refused at start, naming the key, rather than replaced: for
example `0` for an interval, a count or a timeout (`statsIntervalSec`,
`admin.maxConcurrent`, `admin.defaultTimeoutSec`, `alerts.maxAlerts`, …),
`0` for `admin.rateLimitWindowSec` while `admin.rateLimitMax` is set, an unknown
`logging.level`, `admin.allowlistMode`, `dirBrowse.sshHostKeyPolicy` or
`kiosk.defaultKind`, an `admin.allowedCommands` entry that cannot be read as a
command (an unclosed quote, a trailing backslash, or nothing but quotes) or an
`admin.trustedSigners` entry that is not a public key, each named by its index,
an `alerts.categories` entry that is not a category the agent knows (named by
its index, with the list of names; case does not matter, but surrounding space
does, as when the list is matched against alerts),
or `null` for anything but a list or a map (a `null` list
or map reads as empty). The same applies to the environment overrides below.
A blank `admin.allowedCommands` entry names no command and is passed over.
Where `0` has a meaning it is accepted: `admin.rateLimitMax` `0` turns rate
limiting off and `shell.idleTimeoutSec` `0` keeps idle shells open. The checks
are in `Validate` in `pkg/config/config.go`.

Environment overrides:

| Variable | Effect |
| --- | --- |
| `CLIENT_ID`, `SERVER_URL` | override the name and the endpoint. The name has to stay the one the machine is registered with |
| `AUTH_TOKEN` | the [shared secret](#machines-with-the-shared-secret) |
| `AGENT_IDENTITY_FILE`, `AGENT_MODE` | override `identityFile` and `mode` |
| `STATS_INTERVAL_SEC`, `STATS_INTERVAL_BATTERY_SEC`, `HEARTBEAT_INTERVAL_SEC`, `PONG_TIMEOUT_SEC` | runtime tuning |
| `UPDATE_CHECK_ENABLED`, `UPDATE_CHECK_INTERVAL_HOURS` | OS update check tuning |
| `ADMIN_ALLOWED_COMMANDS` | comma-separated allow list |
| `AGENT_SKIP_TLS_VERIFY` | `true/false` to bypass TLS verification (dev only) |
| `AGENT_LOGIN_ENABLED` | `true/false`, whether login terminals are offered (the container image sets `false`) |
| `AGENT_LOGIN_PASSWORDLESS` | comma-separated accounts whose login terminals open without a password |
| `OHM_PORT` | override OpenHardwareMonitor HTTP port (Windows thermal) |
| `LOG_FILE` | log file path; takes precedence over `logging.file` |
| `CLIENT_CONFIG_PATH` | alternate config path (also `--config`) |

A variable that is set but empty counts as unset. A whole-number variable must
be a whole number, and a true/false one must read `true`/`false`, `1`/`0`,
`yes`/`no` or `on`/`off` in any case (the spellings `docker/entrypoint.sh`
accepts). Any other value stops the agent at start with an error naming the
variable and its value, rather than leaving the file's value in force. A value
that parses but can't be used, such as `STATS_INTERVAL_SEC=0`, fails
validation like the same value in the file.

### Config migration

On every start the agent compares its config file with the file's values merged
over the defaults, both read as JSON. When they differ in meaning (keys it no
longer reads, such as the old `docker` section or `admin.requireToken` and
`admin.commandToken`, or keys the file lacks), it
replaces the file with that merge: two-space indented, written to a temporary
file in the same directory, synced and renamed over the original, keeping its
owner, permissions and extended attributes (on Windows its access control list;
the owner becomes the agent's account). A symbolic link is followed to the file
it points to. Formatting or key order alone never causes a rewrite.

A config file that is itself a mount point, such as one bind-mounted into a
container as a single file (`-v ./agent-config.json:/data/agent-config.json`),
cannot be renamed over: the kernel refuses with `EBUSY`. On Linux and Android
the agent reads `/proc/self/mountinfo` first, and when the file is listed there
as a mount point it writes it in place instead: it opens the existing file,
writes the new content from the start, cuts it to the new length and syncs it.
The file keeps its inode, owner and mode. This write is **not atomic**: a crash
or power cut part way through can leave the file cut short or mixed, and the
next start then refuses to load it, naming the parse error, until it is
restored. If the mount table cannot be read or parsed, the file is not written
at all and the migration fails with that reason. Other systems always use the
rename.

The same rule covers every file the dashboard changes through the agent: an
edit (a patch) or an upload that overwrites a file. The new content is built
first, then renamed over the file, or, when the file is a mount point, copied
into it in place. For a mount point the new content is built in the temporary
directory (`$TMPDIR`) rather than beside the file, so a writable file
bind-mounted into a read-only directory can still be changed.

What gets written is the file over the defaults only, taken before environment
overrides and the values the agent derives from them (such as `LOG_FILE`). A
token supplied through `AUTH_TOKEN` is never written. A value the file sets is
never replaced by a default; only a missing key takes one.
The file is rewritten only once the config has loaded and validated. Defaults
written this way stay in the file: a later release that changes a default does
not change it for this machine.

The keys removed and added are logged by name at info level; values are never
logged. If the file cannot be replaced (it has no write permission, the agent
cannot write to its directory or the mount is read-only, it has other hard
links and is not a mount point, or the mount table cannot be read), the agent keeps
running on the migrated config in memory, logs the failure at error level, and
raises a machine alert shown on the dashboard's Overview: severity `error`,
category `config`, source `agent`, with a message such as `Config at
/data/agent-config.json could not be migrated: the file is read-only. Removed:
docker, docker.enabled. Missing: kiosk.listenAddr, 12 more.` It names keys only
and stays within 500 bytes. It follows the alert settings like any other
alert: it is reported only while `alerts.enabled` is on (the default on Linux
only) and `alerts.categories` is empty or lists `config`. Then it is in every
stats sample until the agent restarts, and the next start checks the file
again. With alerts off, the error log line is the only report.

### Allowlist pushed by the control plane

The control plane pushes its command allowlist to the agent on connect and on
every change; `admin.allowlistMode` decides how it combines with
`admin.allowedCommands`. Its entries are read as the file's are: a blank entry
is passed over, and any other entry that cannot be read as a command (an
unclosed quote, a trailing backslash, or nothing but quotes) rejects the whole
push. So does an `admin.allowlistMode` the agent does not know. A rejected push
changes nothing: the allowlist in force stays as it was. The agent logs the
reason at error level and raises a machine alert, severity `error`, category
`config`, source `agent`, such as `The command allowlist the control plane
pushed was not applied: its entry 3 "git \"log" cannot be read as a command:
unclosed quote. The allowlist in force is unchanged.` Entries are counted from
0 in the pushed list. The alert follows `alerts.enabled` and
`alerts.categories` like any other, replaces the one for any earlier rejected
push, and is withdrawn when a push is applied.

### Release signing key

A command whose first word is the absolute path of a binary carrying a valid
detached `<path>.minisig` from a key in `admin.trustedSigners` runs regardless
of the command allow list (see [`ADMIN_REQUIREMENTS.md`](ADMIN_REQUIREMENTS.md)). Every
entry must be a minisign public key (base64, optionally prefixed `minisign:`); an
entry that isn't one stops the agent at start, naming its position. The
list defaults to one key, the Crucible release key (`ReleaseKey` in
[`pkg/config/release_keys.go`](pkg/config/release_keys.go)). Setting the list in
the config file replaces the default: any keys of your own, or `[]` to trust no
signature at all. `admin.signatureTrustStrict` turns the mechanism off whatever
the list holds.

`RevokedReleaseKeys` in the same file maps release keys that must no longer be
trusted to the key that replaced them, or to `""` for none. It ships empty. A
key in that table is never trusted, even where a config file lists it: the
agent drops it at start with a warning naming its minisign key ID. Migrating
the config file also swaps it for its successor (or drops it where there is
none), reported as a changed `admin.trustedSigners`; a successor already in the
list is not added twice, and a list holding no revoked key is left exactly as
written. A successor that was itself revoked later is followed to the newest
key. An entry in the table that is not a public key, or a loop, stops the
agent from loading its config.

To rotate the release key:

1. Make the new public key `ReleaseKey`, so agents whose file does not set
   `admin.trustedSigners` trust it.
2. Add `"<old key>": "<new key>"` to `RevokedReleaseKeys`, so agents whose file
   lists the old key stop trusting it and have their file updated. To revoke a
   key without a replacement, map it to `""`.
3. Sign releases with the new key only. An agent trusts the new key once it
   runs a build containing both changes.

## Registering a machine

Get a pairing code in the dashboard. It works once, for 10 minutes. Then run:

```bash
compute-agent pair https://example.com:8443 --config /etc/compute-agent/config.json
```

It asks for the code, makes a key that never leaves the machine, registers it, stores it with the
server's key in `identity.json`, and sets `clientId` and `serverUrl` in the config, which it creates
if it isn't there. Other settings stay. It shows a check number: an administrator compares it
with the one in the dashboard and approves the machine. Until then it only sends metrics. Start
or restart the agent afterwards. [`docs/DEVICE-IDENTITY.md`](docs/DEVICE-IDENTITY.md) has the protocol.

| `compute-agent pair <server> [code]` | |
| --- | --- |
| `<server>` | The control plane's address. It has to be https, except on this machine itself. A path is ignored |
| `[code]` | The code. Other users of the machine can see it there while the command runs |
| `--code-file PATH` | Reads the code from a file, or with `-` from stdin |
| `--name N` | What the machine is called. Default: `clientId` from the config, or else the host name, with a dash for what a name can't have |
| `--config PATH` | The config file, as for the agent |
| `--replace` | Makes a new key although the machine has one. The old one stays if the server refuses. The server refuses a name it knows, so remove the machine there first or choose another name |
| `--json` | Prints `{"clientId","checkNumber","state"}` on stdout, or `{"error","message"}` when it fails; everything else goes to stderr |

`compute-agent identity [--json] [--config PATH]` shows the name, the key's fingerprint, the check
number and whether the machine is registered: `{"clientId","fingerprint","checkNumber","registered"}`.
Nothing in it is secret.

Both exit with:

| Code | Meaning | `error` with `--json` |
| --- | --- | --- |
| 0 | Done | |
| 1 | Something on this machine is in the way: it is registered already, a file can't be written, the identity is damaged, or that is no code | `local` |
| 2 | Wrong arguments | `usage` |
| 3 | The server refuses | its own word (`bad_code`, `bad_request`, `name_taken`, `rate_limited`), `http_<status>` without one, or `bad_answer` |
| 4 | The server couldn't be reached or didn't answer. If the dashboard lists the machine all the same, remove it there | `unreachable` |

`identity.json` is the machine's identity: whoever copies it can pose as the machine. The agent
refuses to start when others can read it (on Windows, the folder's access list has to see to that)
or when it is damaged, and never makes a new one in its place by itself.

`state.json`, beside it, has the last thing that the server said about this machine, for other
programs: `{"clientId","state","scope","at"}`, with the time in milliseconds of when it became
that. It doesn't say whether the agent is connected. `state` is one of:

- `pending`: waits for approval.
- `approved`, with `scope` `reporting` or `full`.
- `revoked`: the agent tries again every 15 minutes.
- `unknown`: the server refused the key three times in a row, so it doesn't know the machine any
  more. Pair it again.

### Machines with the shared secret

Agents from before this have `authToken`, one secret for all machines. Such an agent still
connects with it, gets its own key registered on that connection, takes `authToken` out of the
config and never uses it again. Nothing has to be typed; an administrator approves the machine
once. The check number is in the log, and `compute-agent identity` shows it. If the connection
was lost at just the wrong moment it isn't known, and the fingerprint is there to compare.

If the config can't be written, or the secret comes from `AUTH_TOKEN`, the agent logs an error at
each start and says `sharedSecretPresent` in its stats: take the secret out by hand. A machine in
reporting mode refuses the server's offer as it does other commands, so run `compute-agent pair` there.

### Reporting mode

With `"mode": "reporting"` the agent sends its stats and nothing else, whatever the server says. It
refuses every command but `device_state` and `agent_update`, and doesn't start direct mode, kiosk,
telephony, login terminals or the watching of containers. The capabilities say so. The server can
only say when to look for an update, not which one: the agent takes the newest release of this
repository, if it is newer. It also looks by itself, every `updateCheckIntervalHours`.

### Direct mode

Direct mode is an optional inbound WSS listener that lets a trusted IDE client reach the agent over a private network, without going through the control plane. It exposes only file and shell operations. It is disabled by default and will not start without all of:

- `directMode.listenAddr`
- `directMode.tlsCertFile` and `directMode.tlsKeyFile`
- `directMode.allowedRoots` (or `dirBrowse.allowedRoots`)
- `directMode.oidc.issuer` and `directMode.oidc.audience`

### Windows thermal telemetry (OpenHardwareMonitor)

- OpenHardwareMonitor’s Remote Web Server must be enabled (Options → Remote Web Server).
- The agent queries `http://localhost:<openHardwareMonitorPort>/data.json` (default `8085`).
- Set `openHardwareMonitorPort` in config or `OHM_PORT` env if the port differs.
- If OHM is unavailable, telemetry falls back to gopsutil sensors (best-effort).

## OS update checks (host maintenance insight)

The agent reports a compact update status summary under `stats.updates` and `stats.securityPatchStatus`:

- **Linux (Debian/Ubuntu)**: uses `apt-get -s upgrade` to count upgradable packages (does not run `apt-get update`), and checks `/var/run/reboot-required` for reboot indication.
- **macOS**: uses `softwareupdate -l` (counts labels; detects restart action).
- **Windows**: queries Windows Update via COM from PowerShell; also checks common reboot-pending registry markers.

Notes:
- These checks are **best-effort** and may require appropriate permissions / services enabled (especially on Windows/macOS).
- The dashboard can request an immediate refresh via the “Check now” button; otherwise the agent refreshes about every 12 hours by default.

## Sleep

On Linux, `stats.sleep` says how the machine sleeps (suspend) since it started: `count`, `failed`,
`lastHardwareSleepUs`, `totalHardwareSleepUs` and `lastSleptUs`, all times in microseconds. The first
four come from `/sys/power/suspend_stats`; the two about hardware are left out where the kernel
doesn't have them. `lastSleptUs` is how long the last sleep was that the agent ran through. Within
about 5 seconds of waking up the agent sends its stats, without waiting for the interval.

## Running

```
./dist/compute-agent --config /etc/compute-agent/config.json
```

The binary logs to stdout and to the file configured via `logging.file`, which rotates at 10 MiB. `--version` prints the build version. Service managers can run the binary directly with the desired config file.

### Linux (supervisord)

`sudo ./install.sh [client-id] [server-url] [pairing-code]` installs supervisord, copies the binary (from `./dist/compute-agent` or `./compute-agent`) to `/opt/agent`, writes a config, [registers the machine](#registering-a-machine), and starts the program. It asks for what isn't given. On a machine that is set up already it only updates the program: config and identity stay. [`compute-agent.supervisord.conf`](compute-agent.supervisord.conf) is the equivalent supervisor program file for manual installs.

The config it writes turns the shell on and leaves `admin.allowedCommands` empty, so list the commands you want `admin_run` to accept.

### Windows service

See [`docs/WINDOWS_SERVICE.md`](docs/WINDOWS_SERVICE.md).

## Login terminals

A `shell_start` command that names a `user` opens a terminal on the system's own `login`
program for that account, as a text console does. `login` asks for the password and opens
the account's session. The agent never falls back to its own shell: where it can't do this
it says so, in the `login` capability and in the `shell_closed` it answers with. It needs
`admin.enableShell`, `shell.login` (on by default) and, on Linux, an agent running as root.

On macOS the agent can also run as an ordinary account, because Apple's `login` is setuid
root. That account's own terminals then open without a password: whoever may open one already
gets into the account through the agent's own shell. `login` asks for the password of every
other account, also of those in `shell.passwordless`, which only root can vouch for. The
sockets are in `~/.compute-agent/terminals`.

Some accounts have no password, such as root on many servers, and then nobody can answer
`login`. Name those in `shell.passwordless`, for example `["root"]`: the agent then starts
`login -f`, as a text console does that logs in by itself. The rest stays the same: it is
still the account's own login session. The control plane's sign-in is all that protects these
accounts, so leave out any that its administrators shouldn't get into. They can already get
into the account the agent runs as, through its own shell. The list is empty by default and
read only from this machine's own config, and the agent logs who opened what. An
entry that can't be an account's name stops the agent from starting. The `login` capability
names the accounts in `meta.passwordless`.

Each one is held by a process of its own, started as `compute-agent keep-terminal`, which
systemd sees as `compute-agent-terminal-<session>.scope`. So what runs in it, an OS update
for example, goes on through:

- a restart or update of the agent, and a restart of supervisord or Docker;
- a restart of the control plane, and a lost network on either side.

Nothing waits for someone to look: the last megabyte or more of output is remembered, and
the person who opened the terminal can come back to it and get what they missed. It ends
when they close it, when its shell ends, or when the machine shuts down.

| Command | Answer |
| --- | --- |
| `shell_start` `{session, user}` | `shell_attached`, then `shell_output`; or `shell_closed` |
| `shell_attach` `{session, offset}` | the same, from that offset on |
| `shell_detach` `{session}` | none; the terminal goes on |
| `shell_list` `{requestId}` | `shell_list_result` `{requestId, terminals: [{session, user, started}]}` |

`shell_input`, `shell_resize` and `shell_close` are those of other shells. `offset` counts
the bytes printed since the start: each `shell_output` carries the offset after it, and
`shell_attached` the one output follows from. When that is later than the one asked for,
the part between is no longer remembered. Its `end` is how far the terminal had got by then:
a client shows output up to there without acting on it, or it would answer again what
programs asked the terminal long ago. Only the person who opened a terminal, as named
in the signed command, can list or attach to it.

## Game streaming

When Sunshine runs on the machine, the `sunshine` capability says so, and where a Moonlight
client reaches it, so that nobody has to type an address:

```json
"sunshine": {"state": "enabled", "meta": {"address": "192.168.1.20", "port": 47989, "hostname": "studio", "gamestreamVersion": "7.1.431.-1"}}
```

`hostname` is the name Sunshine gives itself; `gamestreamVersion` is the GameStream version it
answers as, not Sunshine's own.

- On each telemetry tick the agent asks Sunshine for its `serverinfo` on
  `http://127.0.0.1:47989`, the default port, and waits up to 2 seconds. A Sunshine on another
  port isn't found.
- `address` is the one this machine sends from to reach the control plane: a client on the same
  network reaches it there. Over a VPN to the control plane it is the VPN's address. With the
  control plane on this machine it isn't known, and the capability says so.
- Otherwise the capability is `unavailable`, and its `detail` says why.

## Writing files

With `file_put_*` a client writes a whole file.

| Command | Answer |
| --- | --- |
| `file_put_start` `{requestId, path, size, mode, force, overwrite}` | `file_put_result` `{requestId, ok, path, error, errorCode}` |
| `file_put_chunk` `{requestId, offset, data}` | none, unless it fails |
| `file_put_finish` `{requestId, checksum}` | `file_put_result` `{requestId, ok, path, size, version, error, errorCode}` |

- The chunks have to come in order and add up to `size` bytes, or the upload fails. Only then is
  the file put in its place, in one go.
- A file that was there before keeps its owner, permissions and extended attributes, and a
  symbolic link still leads to it. `mode`, such as `"0644"`, sets other permissions. As with
  patches, below, nothing is changed where one of those can't be kept or where the file has hard
  links.
- Without `overwrite`, a file that is already there is left alone and the upload fails with
  `exists`.
- An upload that nothing more comes for is dropped after five minutes, and what came of it is
  removed.

A `dir_list_response` has `truncated` set when the directory holds more than was listed. The
agent lists up to 5,000 names, or fewer when they are very long.

## Changing parts of files

With `file_patch_*` a client changes a large file by sending only what is new. Agents that can
do this have `patch` among the features of their `file` capability.

| Command | Answer |
| --- | --- |
| `file_patch_start` `{requestId, path, version, edits: [{offset, removeLen, insertLen}], force}` | `file_patch_ready` `{requestId, path}`, or a failed `file_patch_result` |
| `file_patch_chunk` `{requestId, offset, data}` | none, unless it fails |
| `file_patch_finish` `{requestId}` | `file_patch_result` `{requestId, ok, path, size, version, error, errorCode}` |

- Each edit removes `removeLen` bytes at `offset` and puts `insertLen` new ones there. Offsets
  count in the file as it was. The edits are in order and don't overlap. One at the end of the
  file appends.
- The chunks carry the new bytes of all edits, one after another and in order, in base64. Their
  `offset` counts in those bytes. A patch can insert up to 32 MB.
- `version` is the one that `file_get_result` gave for the file the edits were made for. It is
  required. When the file was changed or replaced since, the patch fails with `stale`. Clients
  only compare versions. The answer carries the new one, to go on with.

The agent writes a new file beside the old one and then swaps them, so the file is always the
old or the new one, also after a crash. That needs as much free space as the file takes. The
owner, permissions and extended attributes stay, and so do symbolic links. Where one of those
can't be kept, nothing is changed, and neither is a file with hard links. On Windows the access
list stays, but the owner becomes the agent's account.

`errorCode` is one of `stale`, `not_found`, `permission`, `force_required`, `is_dir`,
`unsupported`, `too_large`, `invalid`, `exists` and `io`.

## Running in Docker

The release workflow publishes `ghcr.io/austinkregel/compute-agent` for
`linux/amd64`, `linux/arm64` and `linux/arm/v7`. Nothing needs to be configured
on disk first — the entrypoint renders a config from environment variables:

```bash
docker run -d --name compute-agent --restart unless-stopped \
  --network host --pid host \
  -v compute-agent-data:/data \
  -e SERVER_URL=wss://your-server/ws/agent \
  -e PAIRING_CODE=code-from-the-dashboard \
  -e CLIENT_ID=your-machine \
  ghcr.io/austinkregel/compute-agent:latest
```

The container registers itself with the code at its first start and prints the check number that an
administrator compares. The machine's key is then in the `/data` volume, so keep that. The code
isn't needed any more; one that is still set does nothing. `docker run -it --rm -v
compute-agent-data:/data ghcr.io/austinkregel/compute-agent pair wss://your-server` asks for the
code instead.

`--network host` and `--pid host` are what make the reported telemetry describe
the *host* rather than the container. `CLIENT_ID` should be set explicitly:
without it the agent falls back to the container hostname, which changes on
every recreate and registers as a new machine in the fleet.

A ready-made compose file lives at [`docker/compose.yaml`](docker/compose.yaml).

### Configuration sources

`docker/entrypoint.sh` picks a config in this order:

| Source | When it wins |
| --- | --- |
| `AGENT_CONFIG_JSON` | Set — the value is a complete config document, written verbatim |
| `/data/options.json` | Present — Home Assistant Supervisor options (the add-on path) |
| `$CLIENT_CONFIG_PATH` | The file exists and this script did not write it |
| Environment variables | Otherwise |

A config the entrypoint generated is marked with a sibling `.generated` file, so
changing an environment variable and restarting re-renders it, while the
entrypoint never overwrites a config you mounted yourself. The agent still
[migrates](#config-migration) whichever file it is given; a config mounted as a
single file (`-v ./agent-config.json:/data/agent-config.json`) is written in
place, which needs the mount to be read-write and is not atomic. Mount it `:ro`
and the agent raises the config alert instead. Whichever source wins, the agent's
own environment overrides (`SERVER_URL`, `CLIENT_ID`,
`STATS_INTERVAL_SEC`, … — see `applyEnvOverrides` in `pkg/config/config.go`)
still apply on top.

### Environment variables

`SERVER_URL` is required, and `PAIRING_CODE` until the machine has an identity in `/data`. A
container from before [machines had keys](#machines-with-the-shared-secret) keeps working with
`AUTH_TOKEN`, moves off it by itself, and complains until you take the variable away (in the
Home Assistant add-on, `auth_token`). `PAIRING_CODE` is only used with the last source above and with
the add-on's options (`pairing_code`); with a config of your own, use `pair` as above. Take an
`authToken` out of `AGENT_CONFIG_JSON` yourself. Beyond the ones the agent itself
reads, the entrypoint understands `LOG_LEVEL`, `TRANSPORT_PATH`,
`MAX_CLOCK_SKEW_SEC`, `ENABLE_SHELL`, `SHELL_IDLE_TIMEOUT_SEC`,
`ADMIN_ALLOWED_CWDS`, `ADMIN_MAX_CONCURRENT`, `ADMIN_DEFAULT_TIMEOUT_SEC`,
`ENABLE_ALERTS`, `ALERTS_SCAN_INTERVAL_SEC` and
`DIRBROWSE_ROOTS` (the last is a comma-separated list).

Variables of removed features stop the entrypoint, naming the variable and
why, while any is set to anything but an empty value:

- `REQUIRE_COMMAND_TOKEN` and `COMMAND_TOKEN`, removed with the command token:
  every command from the control plane is already authenticated by the
  connection's command signature.
- `AGENT_DOCKER_ENABLED` and `AGENT_DOCKER_SOCKET`: the agent no longer
  manages Docker.
- `BACKUP_SOURCE_ROOTS` and `BACKUP_DEST_ROOTS`: the agent no longer runs
  backups.

File access defaults deliberately narrow: only `/data`, plus `/host` when the
host filesystem is mounted there (`-v /:/host:ro`). Widen it explicitly rather
than by mounting more into the container.

A container [updates itself](#updating) like any other install. The replacement
binary lives in the container, so recreating it brings back the image's version,
which updates again when it connects. Pull a newer image to move the starting
version forward. OS update checks are turned off in the rendered config.

### Home Assistant

The [`ha-compute-agent`](https://github.com/austinkregel/ha-compute-agent)
add-on is this same image — the Supervisor writes `/data/options.json` and the
entrypoint renders it, mapping the add-on's volumes (`/homeassistant`, `/ssl`,
`/media`, `/share`) into the directory-browse roots.

## Kiosk Mode

Kiosk mode enables the agent to display a fullscreen window that can be controlled remotely from the dashboard. This is useful for digital signage, status displays, or interactive kiosks.

When enabled, the agent opens a native WebView window that displays content controlled by the dashboard.

### Which Binary to Use

- **Headless binary** (`compute-agent-linux-amd64`, etc.): Use for servers, VMs, containers, or any environment without a display. If kiosk is enabled in config, the agent runs without a kiosk, as it does when a kiosk binary's kiosk cannot start (a missing GUI library, no display); see below.

- **Kiosk binary** (`compute-agent-linux-amd64-kiosk`, etc.): Use for machines with displays where you want kiosk functionality. Requires GUI runtime libraries on Linux.

### Local Build Requirements

If building locally with kiosk support (`make build`):

| Platform | Build Dependencies |
| --- | --- |
| **Linux (22.04+)** | `apt install libgtk-3-dev libwebkit2gtk-4.1-dev` |
| **Linux (20.04)** | `apt install libgtk-3-dev libwebkit2gtk-4.0-dev` then use `make build-kiosk-gtk40` |
| **macOS** | Xcode command line tools (WebKit included) |
| **Windows** | MinGW-w64 or MSVC |

### Enabling Kiosk Mode

Add the kiosk configuration to `agent-config.json`:

```json
{
  "kiosk": {
    "enabled": true,
    "listenAddr": "127.0.0.1:0",
    "fullscreen": true,
    "defaultKind": "page",
    "defaultLayout": "system"
  }
}
```

| Field | Default | Description |
| --- | --- | --- |
| `enabled` | `false` | Enable kiosk mode |
| `listenAddr` | `127.0.0.1:0` | Local HTTP/WS server address (ephemeral port by default). Must not be empty: an empty address would listen on every interface, so write `0.0.0.0:<port>` if that is what you want |
| `fullscreen` | `false` | Open window in fullscreen mode |
| `defaultKind` | `page` | What to display on a cold start: `page`, `dashboard`, or `blank` |
| `defaultLayout` | `system` | Page layout used when `defaultKind` is `page` |

A setting above the kiosk cannot use stops the agent at start. A kiosk that is
enabled but cannot start, because this binary has no kiosk or because it failed
to start, does not: the agent logs the reason at error level and runs without
it, and its `kiosk` capability, in every stats sample, is `unavailable` with
that reason as its `detail`, such as `kiosk.enabled is on but the kiosk could
not start: kiosk mode requires CGO; rebuild with CGO_ENABLED=1`. The control
plane keeps that `detail`; the dashboard does not show it yet.

### What the kiosk shows across restarts

The active content is persisted to `kiosk-content.json` next to `kiosk-layouts.json`,
so restarting the agent resumes whatever was last set from the dashboard rather than
reverting to a default. `defaultKind`/`defaultLayout` apply only on a cold start —
a first run, or after that file is deleted or becomes unreadable.

The built-in `system` layout is a 3x2 grid of host telemetry — CPU, memory, battery,
disk, network, and system health — and reaches nothing outside the machine. The other
built-in presets (`ultrawide`, `wide`, `classic`) include widgets that fetch weather,
news, and crypto data over the public internet.

### Dashboard Control

Each machine has a kiosk page in the dashboard (`/client/<clientId>/kiosk`) that can set the display to:

- **Page**: a widget layout, built from a preset or edited on a grid
- **Dashboard**: live host stats
- **Blank**: an empty screen
- **Message**: a title and message
- **URL**: a web page in an iframe

It can also switch the agent between the headless and kiosk variants. The status indicator is green when the kiosk is connected, yellow when it is running but not connected, and gray when it is offline.

### Security

- The local kiosk HTTP/WS server binds to localhost by default
- WebSocket connections require a random session token generated at startup
- All kiosk commands from the dashboard are signed (same mechanism as shell commands)
- URL content is restricted to `http://` and `https://` schemes only

## Updating

A release build checks GitHub for a newer release each time it connects to the control plane, and installs it. Builds with `dev` in the version skip this check. `updateCheckEnabled` does not turn this off: it covers OS update checks only. The control plane can also ask an agent to update or to switch variants; its `/github-version-release` webhook, which the release workflow can notify, sends that request to every connected agent.

Either way the agent downloads the latest release for its platform, checks it against the release's `checksums.txt`, swaps the binary and restarts. A release without that file is refused. It needs write access to its own binary and install directory.

Before the swap, the agent copies the new binary next to its own as `<binary>.new` (`<binary>.new.exe` on Windows) and runs it as `<binary>.new --check-config --config <path>`, with the agent's own config path and environment, the ones the new binary would be started with. If that exits non-zero, does not finish within 30 seconds, or cannot be started, the update is refused: the running binary stays in place, the copy is removed, and the agent logs the refusal at error level and reports it to the control plane with error `preflight` and the new binary's stderr (first 4 KiB) as the detail, in an `agent_update_result` (a `variant_switch_result` for a variant switch). A failed update started on connect is reported the same way. Releases without `--check-config` (v0.0.60 and earlier, and v0.0.63) exit non-zero on the unknown flag, so an agent never installs one of them.

`compute-agent --check-config [--config PATH]` exits 0 if a start of this binary would accept the config, or 1 with the reason a start would give on stderr. It writes nothing and starts nothing. It makes the refusals a start makes before the agent runs, in the same order and through the same code:

- loading the config: the file read and parsed over the defaults, the environment overrides, validation, and working out the file's [migration](#config-migration). An older file with keys this release no longer reads (such as `admin.requireToken`, `admin.commandToken` or the `docker` section) is accepted as a start accepts it, but not rewritten; the next start migrates it. The message is `failed to load config: <reason>`.
- the logging level, as `failed to init logger: <reason>`. The config loader refuses the same levels first, so in practice this message comes from the loader.
- each subsystem's own check on the settings it reads: the allowlist mode, the admin runner (limits, allowlist entries, trusted signers), the control-plane connection (the `serverUrl` must parse; `heartbeatIntervalSec`, `pongTimeoutSec` and `transport.maxClockSkewSec` must still be positive as durations), telemetry and alerts (`updateCheckIntervalHours` likewise, when `updateCheckEnabled` is on), and the kiosk settings when `kiosk.enabled` is on. The message is `startup failed: <reason>`, the error a start logs as `startup failed`.

What a start only finds by acquiring something is not checked, because checking it would mean doing it: whether the log file (`logging.file` or `LOG_FILE`) and its directory can be created and opened, whether the kiosk can start, whether direct mode is configured well enough to start, and whether the kiosk and direct-mode listeners can bind. A kiosk or direct mode that cannot start leaves the agent running without it, so a start accepts those configs and so does `--check-config`. A listener that cannot bind stops the running agent with an error; `--check-config` does not see that.

## Licence

[MIT](LICENSE)
