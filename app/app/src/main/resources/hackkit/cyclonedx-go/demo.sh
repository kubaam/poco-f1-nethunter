export GOPATH="$HK_ROOT/cache/go" GOFLAGS=-modcacherw GOTOOLCHAIN=local
mkdir "$HK_WORK/hello"; cd "$HK_WORK/hello"
printf 'module example.com/hello\n\ngo 1.21\n\nrequire rsc.io/quote v1.5.2\n\nreplace rsc.io/quote => rsc.io/quote v1.5.1\n' > go.mod
printf 'package main\n\nimport "rsc.io/quote"\n\nfunc main() { println(quote.Hello()) }\n' > main.go
go mod tidy >/dev/null 2>&1
git init -q -b main . && git add . && git -c user.name=Demo -c user.email=demo@example.com commit -qm "Release"; git tag v1.0.0
cyclonedx-gomod app -json -licenses=false -output hello.cdx.json . >"$HK_WORK/tool.log" 2>&1
say "Compiled into the program (note the replaced version of quote)"
jq -r '.components[] | "\(.name) \(.version)"' hello.cdx.json | tee list; grep -q 'rsc.io/quote v1.5.1' list
