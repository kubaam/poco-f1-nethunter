# How a certificate is issued (ACME)
1. Account: the client registers its public key. Keep: account ID, contact, time.
2. Order: the client asks for names. Keep: order ID, names, account ID.
3. Authorization: one per name, proved with a challenge. Keep: challenge type, result, source address, time.
4. Finalize: the client sends a signing request. Keep: its hash and the policy decision.
5. Certificate: the CA signs and publishes to Certificate Transparency logs. Keep: serial number, SCTs, revocation status.
