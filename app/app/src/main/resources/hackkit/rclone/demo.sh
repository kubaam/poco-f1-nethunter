export RCLONE_CONFIG="$HK_WORK/rclone.conf"
rclone config create cloud alias remote="$HK_WORK/provider" >/dev/null
rclone config create secret crypt remote=cloud:backup password="$(openssl rand -hex 16)" --obscure >/dev/null
mkdir "$HK_WORK/files"; echo "fictional" > "$HK_WORK/files/report.txt"
say "Preview"; bash offsite.sh "$HK_WORK/files" secret: 2>&1 | grep -i 'dry.run'
say "Copy and check"; bash offsite.sh "$HK_WORK/files" secret: go 2>&1 | grep -E 'Copied|differences'
echo "changed" > "$HK_WORK/files/report.txt"; bash offsite.sh "$HK_WORK/files" secret: go >/dev/null 2>&1
say "Old version kept"; rclone ls secret:old
if grep -rq fictional "$HK_WORK/provider"; then exit 1; fi; echo "The provider sees only encrypted data"
