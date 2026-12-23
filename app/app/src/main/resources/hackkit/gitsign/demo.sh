gitsign --version
cd "$HK_WORK"; git init -q -b main repo; cd repo
git -c user.name=Demo -c user.email=demo@example.com commit -q --allow-empty -m "Unsigned"
say "Turning signing on for this repository"
bash "$HK_DIR/setup.sh" .; git config --local --get-regexp 'gpg'
say "The older commit has no signature, a maintainer would stop here"
refuses git verify-commit HEAD; echo "Unsigned commit: refused"
