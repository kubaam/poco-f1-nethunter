export BAO_ADDR=http://127.0.0.1:18200 HOME="$HK_WORK"
root="$(openssl rand -hex 16)"
bao server -dev -dev-root-token-id="$root" -dev-listen-address=127.0.0.1:18200 >"$HK_WORK/server.log" 2>&1 &
wait_for curl -fs "$BAO_ADDR/v1/sys/health"
export BAO_TOKEN="$root"
bao kv put secret/jobs/report api_key=fictional >/dev/null
bao kv put secret/jobs/other api_key=fictional >/dev/null
bao policy write report-job report-job.hcl
job="$(bao token create -policy=report-job -ttl=3s -explicit-max-ttl=3s -field=token)"
say "The job gets a token that lives 3 seconds"
BAO_TOKEN="$job" bao kv get -field=api_key secret/jobs/report >/dev/null; echo "report secret: readable"
BAO_TOKEN="$job" refuses bao kv get secret/jobs/other; echo "other secret:  refused"
sleep 4
BAO_TOKEN="$job" refuses bao kv get secret/jobs/report
echo "after expiry:  refused. A real job should stop and alert here, without logging any value"
