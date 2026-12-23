mkdir -p work/server work/agent
spire-server run -config server.conf >"$HK_WORK/server.log" 2>&1 &
wait_for spire-server healthcheck -socketPath work/server.sock
token="$(spire-server token generate -socketPath work/server.sock -spiffeID spiffe://example.org/phone | awk '{print $2}')"
spire-server entry create -socketPath work/server.sock -parentID spiffe://example.org/phone \
  -spiffeID spiffe://example.org/shop/frontend -selector unix:uid:0 >/dev/null
spire-agent run -config agent.conf -joinToken "$token" >"$HK_WORK/agent.log" 2>&1 &
wait_for spire-agent api fetch x509 -socketPath work/agent.sock
say "This process proved who it is and received its identity"
spire-agent api fetch x509 -socketPath work/agent.sock | grep -E 'SPIFFE ID|Valid'
