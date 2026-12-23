# Private CA plan
- Root: 10 years. Its key is created offline and stays on an encrypted USB stick in a safe.
- Intermediate: 1 year, lives on the CA server. Issue the next one 3 months early and serve both.
- Services: 24 hours. A service proves itself with a one-time token, gets a certificate and renews it itself.
