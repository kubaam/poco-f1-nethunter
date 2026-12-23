# What goes where
- Git: the sealed file and the controller's public certificate.
- Private: `secret.example.yaml` with real values, and the controller's private key.
- Recovery: back up the controller key to offline encrypted storage:
  `kubectl get secret -n kube-system -l sealedsecrets.bitnami.com/sealed-secrets-key -o yaml`
- Get the real certificate from your cluster with `kubeseal --fetch-cert > cert.pem`.
