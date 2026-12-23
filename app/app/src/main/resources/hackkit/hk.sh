#!/usr/bin/env bash
# Hack Kit runner. Usage: HK_ID=<tool> bash hk.sh (installs once, then runs the demo)
# Each tool owns /root/hackkit/<tool>. Practice data sits in /var/lib/hackkit, because the
# postgres user cannot enter /root; "work" inside the tool folder links there.
set -euo pipefail
export HK_ROOT=/root/hackkit
export HK_BIN="$HK_ROOT/bin" HK_DIR="$HK_ROOT/$HK_ID" HK_WORK="/var/lib/hackkit/$HK_ID"
export PATH="$HK_BIN:$HK_DIR/.venv/bin:$HK_DIR/node_modules/.bin:$PATH"
export DEBIAN_FRONTEND=noninteractive UV_PYTHON_INSTALL_DIR="$HK_ROOT/python" UV_NO_CACHE=1
export UV_LINK_MODE=copy PYTHONWARNINGS=ignore npm_config_cache="$HK_ROOT/cache/npm" npm_config_update_notifier=false
mkdir -p "$HK_BIN" "$HK_DIR" "$HK_ROOT/cache"
install -d -o root -g root -m 0711 /var/lib/hackkit # only root may create entries here

say() { printf '\n> %s\n' "$*"; }

# Fails the demo unless the command is refused, which is what a guard should do.
refuses() { if "$@" >"$HK_WORK/refused.log" 2>&1; then echo "Expected a refusal: $*" >&2; return 1; fi; }

wait_for() { local _; for _ in $(seq 1 60); do "$@" >/dev/null 2>&1 && return 0; sleep 0.5; done; echo "Timed out waiting for: $*" >&2; return 1; }

hk_apt() {
  local missing=() p
  for p in "$@"; do dpkg -s "$p" 2>/dev/null | grep '^Status: install ok installed' >/dev/null || missing+=("$p"); done
  [ ${#missing[@]} -eq 0 ] && return 0
  (
    flock 9
    dpkg --configure -a # repairs an install that was stopped halfway
    apt-get install -y --no-install-recommends "${missing[@]}" ||
      { apt-get update && apt-get install -y --no-install-recommends "${missing[@]}"; }
  ) 9>"$HK_ROOT/cache/apt.lock"
}

# hk_py <python version> <pinned packages...>: isolated environment, system Python untouched.
hk_py() {
  local version="$1"; shift
  (
    flock 9
    [ -x "$HK_ROOT/uv/bin/uv" ] || { python3 -m venv "$HK_ROOT/uv" && "$HK_ROOT/uv/bin/pip" -q install uv==0.14.0; }
    "$HK_ROOT/uv/bin/uv" python install -q "$version"
  ) 9>"$HK_ROOT/cache/uv.lock"
  "$HK_ROOT/uv/bin/uv" venv -q --clear --python "$version" "$HK_DIR/.venv"
  "$HK_ROOT/uv/bin/uv" pip install -q --python "$HK_DIR/.venv/bin/python" "$@"
}

# hk_npm <pinned packages...>: lifecycle scripts stay off.
hk_npm() {
  hk_apt npm
  [ -f "$HK_DIR/package.json" ] || echo '{"private":true}' > "$HK_DIR/package.json"
  npm install --prefix "$HK_DIR" --ignore-scripts --no-audit --no-fund --loglevel=error "$@"
}

# hk_fetch <url> <sha256> <file>: refuses anything that does not match the pinned checksum.
hk_fetch() {
  curl -fsSL --retry 5 --connect-timeout 20 --speed-limit 1000 --speed-time 60 -o "$3.part" "$1"
  echo "$2  $3.part" | sha256sum -c --quiet - || { rm -f "$3.part"; echo "Checksum mismatch, file deleted: $1" >&2; return 1; }
  mv "$3.part" "$3"
}

# hk_unpack <url> <sha256> <folder inside the archive>: appears only when it is complete.
hk_unpack() {
  local tmp
  [ -f "$3/.complete" ] && return 0
  tmp="$(mktemp -d "$HK_ROOT/cache/dl.$$.XXXXXX")"
  hk_fetch "$1" "$2" "$tmp/file"
  tar -xzf "$tmp/file" -C "$tmp"
  touch "$tmp/$3/.complete"
  rm -rf "$3"; mv "$tmp/$3" "$3"; rm -rf "$tmp"
}

# hk_bin <name> <url> <sha256> [path inside archive]
hk_bin() {
  local name="$1" url="$2" sum="$3" member="${4:-$1}" tmp
  [ "$(cat "$HK_BIN/.$name.sha256" 2>/dev/null)" = "$sum" ] && [ -x "$HK_BIN/$name" ] && return 0
  tmp="$(mktemp -d "$HK_ROOT/cache/dl.$$.XXXXXX")"
  hk_fetch "$url" "$sum" "$tmp/file"
  case "$url" in
    *.tar.gz|*.tgz) tar -xzf "$tmp/file" -C "$tmp" "$member"; mv "$tmp/$member" "$tmp/out" ;;
    *.bz2) bzip2 -dc "$tmp/file" > "$tmp/out" ;;
    *) mv "$tmp/file" "$tmp/out" ;;
  esac
  install -m 0755 "$tmp/out" "$HK_BIN/$name"
  echo "$sum" > "$HK_BIN/.$name.sha256"
  rm -rf "$tmp"
}

# Shared validator for Kubernetes starters: checks files against published schemas, no cluster needed.
hk_kubeconform() {
  hk_bin kubeconform https://github.com/yannh/kubeconform/releases/download/v0.8.0/kubeconform-linux-arm64.tar.gz 1f53fc8e81258197a35e8603054162a5af1de8c5af13746c71ab680d9534ed87
}
kube_check() {
  kubeconform -strict -summary -verbose -schema-location default \
    -schema-location 'https://raw.githubusercontent.com/datreeio/CRDs-catalog/main/{{.Group}}/{{.ResourceKind}}_{{.ResourceAPIVersion}}.json' "$@"
}

# Throwaway PostgreSQL on a private socket. The phone's own database is never touched.
pg_start() {
  PGBIN="$(ls -d /usr/lib/postgresql/*/bin | sort -V | tail -n 1)"
  export PGBIN PGDATA="$HK_WORK/pgdata" PGHOST="$HK_WORK/sock" PGPORT="${1:?port}" PGUSER=postgres PGDATABASE=postgres
  mkdir -p "$PGHOST"; chown -R postgres "$HK_WORK"
  as_pg "$PGBIN/initdb" -D "$PGDATA" -A trust >/dev/null
  printf "%s\n" "listen_addresses=''" "port=$PGPORT" "unix_socket_directories='$PGHOST'" "shared_buffers=16MB" "wal_level=replica" "max_wal_senders=5" >> "$PGDATA/postgresql.conf"
  as_pg "$PGBIN/pg_ctl" -D "$PGDATA" -l "$HK_WORK/pg.log" -w start >/dev/null
}
pg_stop() { [ -f "${PGDATA:-/nonexistent}/postmaster.pid" ] && as_pg "$PGBIN/pg_ctl" -D "$PGDATA" -m immediate stop >/dev/null 2>&1 || true; }
as_pg() { 8>&- setpriv --reuid=postgres --regid=postgres --init-groups env -C "$HK_WORK" HOME="$HK_WORK" "$@"; }

finish() {
  local code=$?
  trap - EXIT
  pg_stop
  rm -rf "$HK_ROOT"/cache/dl.$$.*
  # shellcheck disable=SC2046
  kill $(jobs -p) 2>/dev/null || true
  # A failed demo also forgets the install, so the next tap repairs it.
  if [ "$code" -eq 0 ]; then touch "$HK_DIR/.demo_ok"; echo "HK_RESULT:OK"
  else rm -f "$HK_DIR/.demo_ok" "$HK_DIR/.installed"; echo "HK_RESULT:FAIL exit code $code"; fi
  exit "$code"
}
exec 8>"$HK_ROOT/cache/$HK_ID.lock"
flock -n 8 || { echo "This tool is still running. Try again in a moment."; echo "HK_RESULT:FAIL busy"; exit 1; }
trap finish EXIT
trap 'exit 130' TERM INT HUP # without this a stopped run could count as passed

cd "$HK_DIR"
version="$(sha256sum install.sh | cut -d' ' -f1)"
if [ "$(cat .installed 2>/dev/null)" = "$version" ]; then
  say "Already installed"
else
  say "Installing"
  # shellcheck disable=SC1091
  . ./install.sh
  echo "$version" > .installed
fi
say "Trying it with practice data"
rm -rf work "$HK_WORK"; mkdir -p "$HK_WORK"; ln -s "$HK_WORK" work
# shellcheck disable=SC1091
. ./demo.sh
