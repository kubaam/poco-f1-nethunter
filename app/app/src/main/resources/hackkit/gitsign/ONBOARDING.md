# Signed commits
1. In the project folder run `bash setup.sh .`
2. Commit as usual. A browser opens: pick your work identity, not a private one. The identity becomes public in the log.
3. Check: `gitsign verify --certificate-identity=you@example.com --certificate-oidc-issuer=https://github.com/login/oauth HEAD`
4. Unsigned contribution: do not merge it. Ask the author to sign, or a maintainer reviews and signs the merge commit.
