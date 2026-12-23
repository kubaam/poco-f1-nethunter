export HOME="$HK_WORK" KUBECONFIG="$HK_WORK/kubeconfig"
# "-o yaml" only prints, so this made-up cluster address is never contacted.
cat > "$KUBECONFIG" <<'CONF'
apiVersion: v1
kind: Config
clusters: [{ name: demo, cluster: { server: "https://127.0.0.1:1" } }]
contexts: [{ name: demo, context: { cluster: demo, user: demo } }]
current-context: demo
users: [{ name: demo, user: {} }]
CONF
say "Daily backup of the namespace shop"
velero schedule create shop-daily --schedule "0 2 * * *" --include-namespaces shop --default-volumes-to-fs-backup --ttl 720h -n velero -o yaml | tee "$HK_WORK/schedule.yaml"
say "Rehearsal: restore into a separate namespace"
cat restore.yaml
sed -i '/creationTimestamp: null/d;/^status:/d' "$HK_WORK/schedule.yaml"
kube_check "$HK_WORK/schedule.yaml" restore.yaml
