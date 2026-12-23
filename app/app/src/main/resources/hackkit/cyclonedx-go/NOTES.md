# Go inventory for several modules
- Run once per go.mod and name the file after the module: `api.cdx.json`, `worker.cdx.json`.
- `app` lists what is really compiled in. Set GOOS, GOARCH and `GOFLAGS=-tags=...` exactly like the release build.
- `replace` lines: the inventory shows the replacement, which is the code you ship.
- Release version: tag the commit first, the tool reads the version from Git.
