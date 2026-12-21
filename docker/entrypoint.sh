#!/usr/bin/env bash
# Container entrypoint for the compute agent.
#
# pkg/config.Load() fails if the config file is missing, so a config must exist
# on disk before the binary starts. This script materializes one, serving both
# deployment shapes from a single image:
#
#   * plain Docker / compose — settings arrive as environment variables
#   * Home Assistant add-on  — the Supervisor writes /data/options.json
#
# Source precedence, highest first:
#   1. AGENT_CONFIG_JSON        — a complete config document, used verbatim
#   2. /data/options.json       — Home Assistant Supervisor options
#   3. a user-supplied config file already at $CLIENT_CONFIG_PATH
#   4. environment variables    — rendered into a config below
#
# (3) is distinguished from a config this script wrote on a previous boot by a
# sibling ".generated" marker: without it the file is the operator's and is left
# untouched, with it the file is ours and is re-rendered so changed env vars
# actually take effect.
#
# Anything the Go side already reads from the environment (SERVER_URL,
# AUTH_TOKEN, CLIENT_ID, STATS_INTERVAL_SEC, ... — see applyEnvOverrides in
# pkg/config/config.go) still applies on top of whichever source wins, so a
# mounted config can be adjusted without editing it.
set -euo pipefail

log() { echo "[entrypoint] $*"; }
die() { echo "[entrypoint] ERROR: $*" >&2; exit 1; }

CONFIG_PATH="${CLIENT_CONFIG_PATH:-/data/agent-config.json}"
GENERATED_MARKER="${CONFIG_PATH}.generated"
OPTIONS_FILE="/data/options.json"
# Host filesystem mount point, when the operator passes `-v /:/host:ro`.
HOST_MOUNT="${HOST_MOUNT:-/host}"

mkdir -p "$(dirname "$CONFIG_PATH")"

# ---------------------------------------------------------------------------
# helpers
# ---------------------------------------------------------------------------

# env_or NAME DEFAULT — value of $NAME, or DEFAULT when unset/empty.
env_or() {
  local val="${!1:-}"
  if [ -z "$val" ]; then echo "$2"; else echo "$val"; fi
}

# opt_or KEY DEFAULT — value of .KEY in options.json, or DEFAULT when absent/empty.
opt_or() {
  local val
  val=$(jq -r ".$1 // empty" "$OPTIONS_FILE")
  if [ -z "$val" ]; then echo "$2"; else echo "$val"; fi
}

# to_bool NAME VALUE — canonical JSON true/false. Accepts the spellings people
# actually type in compose files; anything else fails here with a readable
# message rather than as a jq or JSON-unmarshal error further down.
to_bool() {
  case "$(echo "${2:-}" | tr '[:upper:]' '[:lower:]')" in
    1|true|yes|on)   echo "true" ;;
    0|false|no|off)  echo "false" ;;
    *) die "$1 must be true or false, got '${2:-}'" ;;
  esac
}

# to_int NAME VALUE — a bare integer, or a readable failure.
to_int() {
  case "${2:-}" in
    ''|*[!0-9]*) die "$1 must be a whole number, got '${2:-}'" ;;
    *) echo "$2" ;;
  esac
}

# refuse_removed_env NAME... — stops the container when any named variable is
# set (non-empty, as env_or reads it). These configured a feature the agent no
# longer has; carrying on would let the operator believe it still applies.
refuse_removed_env() {
  local name why
  for name in "$@"; do
    [ -n "${!name:-}" ] || continue
    case "$name" in
      REQUIRE_COMMAND_TOKEN|COMMAND_TOKEN)
        why="the agent has no command token, because every command from the server already carries a signature that the agent checks before running it." ;;
      AGENT_DOCKER_ENABLED|AGENT_DOCKER_SOCKET)
        why="the agent no longer manages Docker; containers are managed from a terminal session." ;;
      BACKUP_SOURCE_ROOTS|BACKUP_DEST_ROOTS)
        why="the agent no longer runs backups." ;;
      *)
        die "refuse_removed_env: no reason is recorded for $name" ;;
    esac
    die "$name was removed and no longer does anything: $why Unset $name."
  done
}

# json_list_from_csv "a,b,c" — a JSON array; empty input yields [].
json_list_from_csv() {
  if [ -z "${1:-}" ]; then
    echo '[]'
  else
    jq -cn --arg csv "$1" '$csv | split(",") | map(select(length > 0))'
  fi
}

# render_config — writes $CONFIG_PATH from the CFG_* variables set by a collector.
# Written with mode 0600 first. The shared secret of agents from
# before docs/DEVICE-IDENTITY.md is never written; the agent takes AUTH_TOKEN from the environment.
render_config() {
  local tmp="${CONFIG_PATH}.tmp"
  ( umask 077
    jq -n \
      --arg clientId "$CFG_CLIENT_ID" \
      --arg serverUrl "$CFG_SERVER_URL" \
      --argjson statsIntervalSec "$CFG_STATS_INTERVAL" \
      --arg mode "$CFG_MODE" \
      --argjson heartbeatIntervalSec "$CFG_HEARTBEAT_INTERVAL" \
      --argjson pongTimeoutSec "$CFG_PONG_TIMEOUT" \
      --argjson updateCheckEnabled "$CFG_UPDATE_CHECK" \
      --arg logLevel "$CFG_LOG_LEVEL" \
      --argjson skipTlsVerify "$CFG_SKIP_TLS" \
      --arg transportPath "$CFG_TRANSPORT_PATH" \
      --argjson maxClockSkewSec "$CFG_MAX_CLOCK_SKEW" \
      --argjson enableShell "$CFG_ENABLE_SHELL" \
      --argjson shellIdleTimeoutSec "$CFG_SHELL_IDLE_TIMEOUT" \
      --argjson allowedCommands "$CFG_ALLOWED_COMMANDS" \
      --argjson allowedCwds "$CFG_ALLOWED_CWDS" \
      --argjson adminMaxConcurrent "$CFG_ADMIN_MAX_CONCURRENT" \
      --argjson adminDefaultTimeoutSec "$CFG_ADMIN_DEFAULT_TIMEOUT" \
      --argjson enableAlerts "$CFG_ENABLE_ALERTS" \
      --argjson alertsScanIntervalSec "$CFG_ALERTS_SCAN_INTERVAL" \
      --argjson dirBrowseRoots "$CFG_DIRBROWSE_ROOTS" \
      --arg logFile "$CFG_LOG_FILE" \
      '{
        clientId: $clientId,
        serverUrl: $serverUrl,
        mode: $mode,
        statsIntervalSec: $statsIntervalSec,
        heartbeatIntervalSec: $heartbeatIntervalSec,
        pongTimeoutSec: $pongTimeoutSec,
        updateCheckEnabled: $updateCheckEnabled,
        connectivity: { dnsTestHost: "", tcpTestHost: "", tcpTestPort: 53 },
        admin: {
          enableShell: $enableShell,
          allowedCommands: $allowedCommands,
          allowedCwds: $allowedCwds,
          maxConcurrent: $adminMaxConcurrent,
          defaultTimeoutSec: $adminDefaultTimeoutSec,
          rateLimitMax: 0,
          rateLimitWindowSec: 0
        },
        transport: {
          skipTlsVerify: $skipTlsVerify,
          path: $transportPath,
          maxClockSkewSec: $maxClockSkewSec
        },
        logging: { file: $logFile, level: $logLevel },
        shell: { command: "/bin/bash", args: ["-l"], idleTimeoutSec: $shellIdleTimeoutSec },
        dirBrowse: {
          allowedRoots: $dirBrowseRoots,
          sshHostKeyPolicy: "known_hosts",
          smbProfiles: {}
        },
        kiosk: { enabled: false },
        alerts: {
          enabled: $enableAlerts,
          scanIntervalSec: $alertsScanIntervalSec,
          maxAlerts: 50,
          lookbackHours: 24,
          categories: []
        },
        variant: { desired: "headless" }
      }' > "$tmp"
  )
  mv "$tmp" "$CONFIG_PATH"
  : > "$GENERATED_MARKER"
}

# register — pairs the machine when there is a code and it has no identity yet. The identity is
# kept beside the config, so the volume has to outlast the container. A code that is still set
# afterwards does nothing.
register() {
  local identity="${AGENT_IDENTITY_FILE:-$(dirname "$CONFIG_PATH")/identity.json}"
  if [ -n "${AUTH_TOKEN:-}" ]; then
    export AUTH_TOKEN
  else
    # Not the empty string: the agent would not see the difference, but people would.
    unset AUTH_TOKEN
  fi
  if [ -f "$identity" ]; then
    [ -z "${PAIRING_CODE:-}" ] || log "this machine has an identity already; the pairing code is not used"
  elif [ -n "${PAIRING_CODE:-}" ]; then
    printf '%s\n' "$PAIRING_CODE" | /usr/local/bin/compute-agent pair "$CFG_SERVER_URL" \
      --name "$CFG_CLIENT_ID" --config "$CONFIG_PATH" --code-file - || die "the machine isn't registered"
  elif [ -z "${AUTH_TOKEN:-}" ]; then
    die "this machine isn't registered: set PAIRING_CODE (pairing_code in the add-on) to a code from the dashboard"
  fi
  unset PAIRING_CODE
}

# ---------------------------------------------------------------------------
# collectors
# ---------------------------------------------------------------------------

# Values shared by both collectors. updateCheckEnabled covers OS package updates
# only, which in here would describe the image, not the machine. The agent still
# updates its own binary (see "Updating" in README.md).
collect_common_defaults() {
  CFG_UPDATE_CHECK="false"
  CFG_LOG_FILE="/data/agent.log"
}

collect_from_options() {
  log "Home Assistant add-on mode (reading $OPTIONS_FILE)"
  collect_common_defaults

  CFG_CLIENT_ID=$(opt_or "client_id" "$(hostname)")
  CFG_SERVER_URL=$(opt_or "server_url" "")
  # The agent reads both the same way as in plain Docker.
  AUTH_TOKEN=$(opt_or "auth_token" "")
  PAIRING_CODE=$(opt_or "pairing_code" "")
  CFG_MODE=$(opt_or "mode" "full")
  CFG_STATS_INTERVAL=$(opt_or "stats_interval_sec" "60")
  CFG_HEARTBEAT_INTERVAL=$(opt_or "heartbeat_interval_sec" "20")
  CFG_PONG_TIMEOUT=$(opt_or "pong_timeout_sec" "90")
  CFG_LOG_LEVEL=$(opt_or "log_level" "info")
  CFG_SKIP_TLS=$(opt_or "skip_tls_verify" "false")
  CFG_TRANSPORT_PATH=$(opt_or "transport_path" "/ws/agent")
  CFG_MAX_CLOCK_SKEW=$(opt_or "max_clock_skew_sec" "300")
  CFG_ENABLE_SHELL=$(opt_or "enable_shell" "false")
  CFG_SHELL_IDLE_TIMEOUT=$(opt_or "shell_idle_timeout_sec" "60")
  CFG_ADMIN_MAX_CONCURRENT=$(opt_or "admin_max_concurrent" "1")
  CFG_ADMIN_DEFAULT_TIMEOUT=$(opt_or "admin_default_timeout_sec" "30")
  CFG_ENABLE_ALERTS=$(opt_or "enable_alerts" "true")
  CFG_ALERTS_SCAN_INTERVAL=$(opt_or "alerts_scan_interval_sec" "300")
  CFG_ALLOWED_COMMANDS=$(jq -c '.allowed_commands // []' "$OPTIONS_FILE")
  CFG_ALLOWED_CWDS=$(jq -c '.allowed_cwds // []' "$OPTIONS_FILE")

  # Supervisor-mapped volumes (see the add-on's config.yaml `map:` block).
  CFG_DIRBROWSE_ROOTS='["/homeassistant","/share","/ssl","/media","/data"]'
}

collect_from_env() {
  log "environment mode"
  collect_common_defaults

  CFG_CLIENT_ID=$(env_or CLIENT_ID "$(hostname)")
  if [ -z "${CLIENT_ID:-}" ]; then
    # Without --network host or --hostname, this is the container ID, which
    # changes on every recreate and shows up as a brand-new machine in the
    # fleet roster.
    log "WARNING: CLIENT_ID unset, falling back to hostname '$CFG_CLIENT_ID'"
  fi
  CFG_SERVER_URL=$(env_or SERVER_URL "")
  CFG_MODE=$(env_or AGENT_MODE "full")
  CFG_STATS_INTERVAL=$(to_int STATS_INTERVAL_SEC "$(env_or STATS_INTERVAL_SEC "60")")
  CFG_HEARTBEAT_INTERVAL=$(to_int HEARTBEAT_INTERVAL_SEC "$(env_or HEARTBEAT_INTERVAL_SEC "20")")
  CFG_PONG_TIMEOUT=$(to_int PONG_TIMEOUT_SEC "$(env_or PONG_TIMEOUT_SEC "90")")
  CFG_LOG_LEVEL=$(env_or LOG_LEVEL "info")
  CFG_SKIP_TLS=$(to_bool AGENT_SKIP_TLS_VERIFY "$(env_or AGENT_SKIP_TLS_VERIFY "false")")
  CFG_TRANSPORT_PATH=$(env_or TRANSPORT_PATH "/ws/agent")
  CFG_MAX_CLOCK_SKEW=$(to_int MAX_CLOCK_SKEW_SEC "$(env_or MAX_CLOCK_SKEW_SEC "300")")
  CFG_ENABLE_SHELL=$(to_bool ENABLE_SHELL "$(env_or ENABLE_SHELL "false")")
  CFG_SHELL_IDLE_TIMEOUT=$(to_int SHELL_IDLE_TIMEOUT_SEC "$(env_or SHELL_IDLE_TIMEOUT_SEC "60")")
  CFG_ADMIN_MAX_CONCURRENT=$(to_int ADMIN_MAX_CONCURRENT "$(env_or ADMIN_MAX_CONCURRENT "1")")
  CFG_ADMIN_DEFAULT_TIMEOUT=$(to_int ADMIN_DEFAULT_TIMEOUT_SEC "$(env_or ADMIN_DEFAULT_TIMEOUT_SEC "30")")
  CFG_ENABLE_ALERTS=$(to_bool ENABLE_ALERTS "$(env_or ENABLE_ALERTS "true")")
  CFG_ALERTS_SCAN_INTERVAL=$(to_int ALERTS_SCAN_INTERVAL_SEC "$(env_or ALERTS_SCAN_INTERVAL_SEC "300")")
  CFG_ALLOWED_COMMANDS=$(json_list_from_csv "${ADMIN_ALLOWED_COMMANDS:-}")
  CFG_ALLOWED_CWDS=$(json_list_from_csv "${ADMIN_ALLOWED_CWDS:-}")

  # Default file roots stay narrow: the agent's own /data volume, plus the host
  # filesystem only when the operator explicitly mounted it. Widen deliberately
  # with DIRBROWSE_ROOTS.
  local default_roots="/data"
  if [ -d "$HOST_MOUNT" ]; then
    log "host filesystem detected at $HOST_MOUNT"
    default_roots="/data,$HOST_MOUNT"
  fi
  CFG_DIRBROWSE_ROOTS=$(json_list_from_csv "$(env_or DIRBROWSE_ROOTS "$default_roots")")
}

# ---------------------------------------------------------------------------
# main
# ---------------------------------------------------------------------------

# `docker run -it … pair <server>` and `… identity`: the agent's own commands, on this config.
case "${1:-}" in
  pair|identity)
    # The config that pair creates is no operator's: the next start renders it from the environment.
    [ -f "$CONFIG_PATH" ] || : > "$GENERATED_MARKER"
    exec /usr/local/bin/compute-agent "$@" --config "$CONFIG_PATH"
    ;;
esac

refuse_removed_env REQUIRE_COMMAND_TOKEN COMMAND_TOKEN \
  AGENT_DOCKER_ENABLED AGENT_DOCKER_SOCKET BACKUP_SOURCE_ROOTS BACKUP_DEST_ROOTS

if [ -n "${AGENT_CONFIG_JSON:-}" ]; then
  log "writing config from AGENT_CONFIG_JSON -> $CONFIG_PATH"
  ( umask 077; printf '%s' "$AGENT_CONFIG_JSON" > "${CONFIG_PATH}.tmp" )
  mv "${CONFIG_PATH}.tmp" "$CONFIG_PATH"
  rm -f "$GENERATED_MARKER"
elif [ -f "$OPTIONS_FILE" ]; then
  collect_from_options
  [ -n "$CFG_SERVER_URL" ] || die "server_url is required"
  render_config
  log "config written to $CONFIG_PATH"
  register
elif [ -f "$CONFIG_PATH" ] && [ ! -f "$GENERATED_MARKER" ]; then
  log "using operator-supplied config at $CONFIG_PATH"
else
  collect_from_env
  [ -n "$CFG_SERVER_URL" ] || die "SERVER_URL is required (or mount a config at $CONFIG_PATH)"
  render_config
  log "config written to $CONFIG_PATH"
  register
fi

log "starting $(/usr/local/bin/compute-agent --version 2>/dev/null || echo compute-agent)"
exec "$@"
