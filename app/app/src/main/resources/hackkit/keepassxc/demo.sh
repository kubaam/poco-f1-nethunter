export QT_QPA_PLATFORM=offscreen
db="$HK_WORK/demo.kdbx"; pw="$(openssl rand -hex 16)"
kp() { local cmd="$1"; shift; printf '%s\n' "$pw" | keepassxc-cli "$cmd" -q "$@"; }
printf '%s\n%s\n' "$pw" "$pw" | keepassxc-cli db-create -q -p "$db" >/dev/null
kp mkdir "$db" Personal; kp mkdir "$db" Team
kp add -u robin -g -L 24 "$db" "Personal/Fictional mail"
say "The vault"; kp ls -R "$db"
say "Recovery exercise: lose the file, open the backup"
cp "$db" "$HK_WORK/backup.kdbx"; rm "$db"
kp show -a username "$HK_WORK/backup.kdbx" "Personal/Fictional mail" | grep -x robin
