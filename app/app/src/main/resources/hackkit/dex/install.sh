# No ready-made arm64 file exists, so it is built from the official source at one exact commit.
# Go checks every module against its checksum database. Takes several minutes.
hk_apt git golang-go gcc libc6-dev
commit=75eb19238e10fc4750e7efb05a4031b254b04029
if [ "$(cat src/.built 2>/dev/null)" != "$commit" ]; then
  rm -rf src; git init -q src
  git -C src fetch -q --depth 1 https://github.com/dexidp/dex.git "$commit"
  git -C src checkout -q FETCH_HEAD
  (cd src && GOPATH="$HK_ROOT/cache/go" GOFLAGS=-modcacherw go build -p 2 -o "$HK_BIN/dex" ./cmd/dex)
  echo "$commit" > src/.built
fi
