#!/usr/bin/env bash
# Bring the assessment stack up or down: the OctaStrike server, an optional Juice Shop
# target, and the PentAGI stack (docker compose), with PentAGI's worker containers
# optionally locked to the target's network.
#
#   scripts/stack.sh up [--pentagi] [--juice-shop] [--lock-scope] | --all
#   scripts/stack.sh status
#   scripts/stack.sh down [--pentagi] [--juice-shop]
#   scripts/stack.sh unlock-scope
#
# --lock-scope   PentAGI does not enforce scope (S0: it port-scanned the whole host).
#                This puts its worker containers on an internal Docker network
#                ($SCOPE_NET) that only the target container joins: workers can reach
#                the target and nothing else (no host, no internet, so no tool installs).
#                Applies to a containerized target (Juice Shop here). For a remote
#                target, restrict egress on the host instead (orchestrator/README.md).
#
# Environment:
#   PENTAGI_DIR      PentAGI checkout with docker-compose.yml + .env (default: ../pentagi)
#   PENTAGI_TOKEN    if set, `up --pentagi` runs the preflight (no LLM spend)
#   OCTASTRIKE_PORT  OctaStrike server port (default 8888)
#   JUICE_NAME       target container name (default juice-shop)
#   SCOPE_NET        internal network name for --lock-scope (default pentagi-scope)
#
# Stopping never deletes PentAGI's volumes (flows, users, tokens are kept).

set -euo pipefail

REPO="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
PENTAGI_DIR="${PENTAGI_DIR:-$REPO/../pentagi}"
OCTASTRIKE_PORT="${OCTASTRIKE_PORT:-8888}"
JUICE_NAME="${JUICE_NAME:-juice-shop}"
JUICE_IMAGE="${JUICE_IMAGE:-bkimminich/juice-shop}"
SCOPE_NET="${SCOPE_NET:-pentagi-scope}"
RUN_DIR="$REPO/.run"
PY="$REPO/octastrike-env/bin/python"
[ -x "$PY" ] || PY="$(command -v python3)"

say()  { printf '▶ %s\n' "$*"; }
ok()   { printf '  ✔ %s\n' "$*"; }
warn() { printf '  ! %s\n' "$*" >&2; }
die()  { printf '  ✘ %s\n' "$*" >&2; exit 1; }

# wait_http URL SECONDS [curl opts...]: wait for an HTTP 2xx/3xx.
wait_http() {
  local url="$1" secs="$2"; shift 2
  local i
  for ((i = 0; i < secs; i++)); do
    if curl -fsS -o /dev/null --max-time 3 "$@" "$url" 2>/dev/null; then return 0; fi
    sleep 1
  done
  return 1
}

compose() { docker compose --progress quiet --project-directory "$PENTAGI_DIR" -f "$PENTAGI_DIR/docker-compose.yml" "$@"; }

need_pentagi_dir() {
  [ -f "$PENTAGI_DIR/docker-compose.yml" ] || die "no PentAGI at $PENTAGI_DIR (set PENTAGI_DIR)"
  [ -f "$PENTAGI_DIR/.env" ] || die "$PENTAGI_DIR/.env missing (copy .env.example, add an LLM key)"
}

# set_env FILE KEY VALUE: set KEY=VALUE in a dotenv file (portable; no sed -i).
set_env() {
  local file="$1" key="$2" value="$3" tmp
  tmp="$(mktemp)"
  awk -v k="$key" -v v="$value" '
    BEGIN { done = 0 }
    $0 ~ "^"k"=" { print k"="v; done = 1; next }
    { print }
    END { if (!done) print k"="v }' "$file" > "$tmp"
  cat "$tmp" > "$file" && rm -f "$tmp"   # keep the file's permissions
}

get_env() { awk -F= -v k="$1" '$1 == k { sub(/^[^=]*=/, ""); print; exit }' "$2" 2>/dev/null; }

# ---------------------------------------------------------------------------

octastrike_up() {
  say "OctaStrike server (:$OCTASTRIKE_PORT)"
  if wait_http "http://127.0.0.1:$OCTASTRIKE_PORT/health" 1; then ok "already running"; return; fi
  mkdir -p "$RUN_DIR"
  (cd "$REPO" && nohup "$PY" hexstrike_server.py --port "$OCTASTRIKE_PORT" \
      > "$RUN_DIR/octastrike-server.out" 2>&1 & echo $! > "$RUN_DIR/octastrike-server.pid")
  wait_http "http://127.0.0.1:$OCTASTRIKE_PORT/health" 60 \
    || die "server did not become healthy; see $RUN_DIR/octastrike-server.out"
  # $! can be a launcher that re-execs Python (macOS framework builds): record the
  # process actually listening. Nothing listened before we started, so it is ours.
  local listener
  listener="$(lsof -t -iTCP:"$OCTASTRIKE_PORT" -sTCP:LISTEN 2>/dev/null | head -1 || true)"
  [ -n "$listener" ] && echo "$listener" > "$RUN_DIR/octastrike-server.pid"
  ok "started (pid $(cat "$RUN_DIR/octastrike-server.pid"), log $RUN_DIR/octastrike-server.out)"
}

octastrike_down() {
  say "OctaStrike server"
  local pidf="$RUN_DIR/octastrike-server.pid"
  if [ -f "$pidf" ] && kill -0 "$(cat "$pidf")" 2>/dev/null; then
    kill "$(cat "$pidf")" && rm -f "$pidf"
    local i
    for ((i = 0; i < 10; i++)); do
      wait_http "http://127.0.0.1:$OCTASTRIKE_PORT/health" 1 || break
    done
    ok "stopped"
  else
    rm -f "$pidf"; ok "not running (or not started by this script)"
  fi
}

juice_up() {
  say "Juice Shop target ($JUICE_NAME, 127.0.0.1:3000)"
  if [ "$(docker inspect -f '{{.State.Running}}' "$JUICE_NAME" 2>/dev/null)" = "true" ]; then
    ok "already running"
  elif docker inspect "$JUICE_NAME" >/dev/null 2>&1; then
    docker start "$JUICE_NAME" >/dev/null && ok "started"
  else
    docker run -d --name "$JUICE_NAME" -p 127.0.0.1:3000:3000 "$JUICE_IMAGE" >/dev/null && ok "created"
  fi
  wait_http "http://127.0.0.1:3000" 90 || die "Juice Shop not answering on :3000"
  ok "answering on http://localhost:3000"
}

juice_down() {
  say "Juice Shop target"
  docker stop "$JUICE_NAME" >/dev/null 2>&1 && ok "stopped" || ok "not running"
}

lock_scope() {
  need_pentagi_dir
  say "Locking PentAGI workers to network $SCOPE_NET (target: $JUICE_NAME)"
  docker inspect "$JUICE_NAME" >/dev/null 2>&1 || die "target container $JUICE_NAME not found (use --juice-shop)"
  if ! docker network inspect "$SCOPE_NET" >/dev/null 2>&1; then
    docker network create --internal "$SCOPE_NET" >/dev/null && ok "created internal network $SCOPE_NET"
  elif [ "$(docker network inspect -f '{{.Internal}}' "$SCOPE_NET")" != "true" ]; then
    die "network $SCOPE_NET exists but is not --internal; remove it or set SCOPE_NET"
  fi
  if docker network inspect -f '{{range .Containers}}{{.Name}} {{end}}' "$SCOPE_NET" | grep -qw "$JUICE_NAME"; then
    ok "$JUICE_NAME already on $SCOPE_NET"
  else
    docker network connect "$SCOPE_NET" "$JUICE_NAME" && ok "connected $JUICE_NAME"
  fi
  if [ "$(get_env DOCKER_NETWORK "$PENTAGI_DIR/.env")" != "$SCOPE_NET" ]; then
    set_env "$PENTAGI_DIR/.env" DOCKER_NETWORK "$SCOPE_NET"
    ok "PentAGI .env: DOCKER_NETWORK=$SCOPE_NET (applied on the next PentAGI start)"
  fi
  printf '\n  For runs, PentAGI must address the target by container name:\n'
  printf '    export PENTAGI_TARGET_MAP=localhost=%s,127.0.0.1=%s\n' "$JUICE_NAME" "$JUICE_NAME"
  printf '  and keep --target http://localhost:3000 (OctaStrike uses it as-is).\n'
}

unlock_scope() {
  need_pentagi_dir
  say "Unlocking PentAGI workers"
  set_env "$PENTAGI_DIR/.env" DOCKER_NETWORK ""
  ok "PentAGI .env: DOCKER_NETWORK cleared"
  if docker ps --format '{{.Names}}' | grep -qx pentagi; then
    compose up -d >/dev/null && ok "PentAGI restarted"
  fi
  printf '  unset PENTAGI_TARGET_MAP   # back to localhost=host.docker.internal\n'
}

pentagi_up() {
  need_pentagi_dir
  say "PentAGI stack ($PENTAGI_DIR)"
  if ! grep -Eq '^(OPEN_AI_KEY|ANTHROPIC_API_KEY|GEMINI_API_KEY|DEEPSEEK_API_KEY|BEDROCK_[A-Z_]+|OLLAMA_SERVER_URL)=.+' "$PENTAGI_DIR/.env"; then
    warn "no LLM provider key in $PENTAGI_DIR/.env: flows will fail until one is added"
  fi
  compose up -d >/dev/null
  wait_http "https://localhost:8443" 120 -k || die "PentAGI UI not answering on https://localhost:8443"
  ok "UI/API on https://localhost:8443"
  if [ -n "${PENTAGI_TOKEN:-}" ]; then
    (cd "$REPO" && "$PY" -m orchestrator.pentagi_check --target "http://localhost:3000") \
      || warn "preflight failed (see above)"
  else
    warn "PENTAGI_TOKEN not set: create one in the UI (Settings → API Tokens), then"
    warn "  export PENTAGI_TOKEN=<token> && $PY -m orchestrator.pentagi_check"
  fi
}

pentagi_down() {
  need_pentagi_dir
  say "PentAGI stack"
  # Workers PentAGI started for flows aren't part of the compose project.
  local workers
  workers="$(docker ps -q --filter 'name=pentagi-terminal-')"
  [ -n "$workers" ] && docker stop $workers >/dev/null && ok "stopped flow worker containers"
  compose stop >/dev/null && ok "stopped (volumes kept)"
}

status() {
  say "Status"
  wait_http "http://127.0.0.1:$OCTASTRIKE_PORT/health" 1 && ok "OctaStrike server :$OCTASTRIKE_PORT" \
    || warn "OctaStrike server not running"
  [ "$(docker inspect -f '{{.State.Running}}' "$JUICE_NAME" 2>/dev/null)" = "true" ] \
    && ok "Juice Shop ($JUICE_NAME)" || warn "Juice Shop not running"
  if wait_http "https://localhost:8443" 1 -k; then ok "PentAGI https://localhost:8443"; else warn "PentAGI not running"; fi
  if [ -f "$PENTAGI_DIR/.env" ]; then
    local net; net="$(get_env DOCKER_NETWORK "$PENTAGI_DIR/.env")"
    [ -n "$net" ] && ok "PentAGI workers locked to network $net" || warn "PentAGI workers not scope-locked"
  fi
}

# ---------------------------------------------------------------------------

cmd="${1:-}"; [ $# -gt 0 ] && shift
want_pentagi=0 want_juice=0 want_lock=0
for arg in "$@"; do
  case "$arg" in
    --pentagi) want_pentagi=1 ;;
    --juice-shop) want_juice=1 ;;
    --lock-scope) want_lock=1 ;;
    --all) want_pentagi=1; want_juice=1 ;;
    *) die "unknown option $arg" ;;
  esac
done

case "$cmd" in
  up)
    command -v docker >/dev/null || { [ $((want_pentagi + want_juice + want_lock)) -eq 0 ] || die "docker not found"; }
    octastrike_up
    [ $want_juice -eq 1 ] && juice_up
    [ $want_lock -eq 1 ] && lock_scope
    [ $want_pentagi -eq 1 ] && pentagi_up
    [ $want_lock -eq 1 ] && [ $want_pentagi -eq 0 ] && warn "restart PentAGI to apply the lock: $0 up --pentagi"
    status
    ;;
  down)
    octastrike_down
    [ $want_juice -eq 1 ] && juice_down
    [ $want_pentagi -eq 1 ] && pentagi_down
    true
    ;;
  status) status ;;
  unlock-scope) unlock_scope ;;
  *) sed -n '2,24p' "$0" | sed 's/^# \{0,1\}//'; exit 2 ;;
esac
