# Signing without keeping a key
| Who | Example | Job |
|---|---|---|
| Identity provider | GitHub Actions, Google | confirms who is signing |
| Certificate issuer | Fulcio | gives a certificate that lives 10 minutes |
| Log | Rekor | records when it happened |
| Verifier | you, your release gate | checks identity, issuer and log time |

Signing time is what counts: the certificate must have been valid when the log recorded the signature.
At verification time, weeks later, it has long expired, and that is fine.
