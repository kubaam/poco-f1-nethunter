cd "$HK_WORK"; git init -q -b main repo; cd repo
git config user.name Demo; git config user.email demo@example.com
install -m 0755 "$HK_DIR/pre-commit" .git/hooks/pre-commit
echo 'color=blue' > settings.ini; git add .; git commit -qm "Safe commit"
say "The safe file was committed. Now a file with a made-up key"
fake="$(tr -dc 'a-z0-9' </dev/urandom | head -c 36 || true)"
echo "github_token = \"ghp_$fake\"" > leak.ini; git add .
refuses git commit -m "Leaky commit"
cat "$HK_WORK/refused.log"
if grep -q "$fake" "$HK_WORK/refused.log"; then echo "The alert leaked the value" >&2; exit 1; fi
say "Commit blocked and the value stayed hidden"
