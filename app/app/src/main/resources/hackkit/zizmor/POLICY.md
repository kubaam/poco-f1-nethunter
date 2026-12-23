# Workflow policy
- `permissions: {}` at the top, each job adds only what it needs.
- Every action is pinned to a full commit SHA with the version in a comment.
- `persist-credentials: false` on every checkout.
- Exception: a `# zizmor: ignore[rule]` comment with owner and expiry date, for example `(kim, until 2027-03-31)`. Expired ones are removed on the first Monday of the month.
