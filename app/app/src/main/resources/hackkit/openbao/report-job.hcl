# The nightly report job may read one secret. Everything else is denied by default.
path "secret/data/jobs/report" {
  capabilities = ["read"]
}
