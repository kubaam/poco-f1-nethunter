export HOME="$HK_WORK" XDG_DATA_HOME="$HK_WORK" XDG_CACHE_HOME="$HK_WORK" TMPDIR="$HK_WORK" SHARED_SECRET COOKIE_SECRET IDP_CLIENT_SECRET=placeholder
SHARED_SECRET="$(openssl rand -base64 32)" COOKIE_SECRET="$(openssl rand -base64 32)"
accepts() { # anything wrong in the file or in a rule is reported at the start
  # Its own network without any connection: some of its ports listen on every interface.
  timeout 20 unshare -n sh -c 'ip link set lo up; exec pomerium --config "$1"' sh "$1" >"$HK_WORK/pomerium.log" 2>&1 || true
  grep '"grpc-port"' "$HK_WORK/pomerium.log" >/dev/null || return 1
  if grep -E '^Error: (config|error creating)' "$HK_WORK/pomerium.log"; then return 1; fi
}
say "Pomerium reads config.yaml, this takes up to 20 seconds"
accepts config.yaml; echo "Accepted: the wiki is for the engineering group at example.com only"
sed 's/- domain:/- domian:/' config.yaml > "$HK_WORK/typo.yaml"
if accepts "$HK_WORK/typo.yaml"; then echo "The typo was not noticed" >&2; exit 1; fi
echo "A typo in the rule: refused"
echo "The proxy part does not start on most phone kernels, so run Pomerium itself on a server"
