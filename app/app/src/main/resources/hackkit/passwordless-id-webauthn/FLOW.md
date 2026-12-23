# Passkey registration
1. Server: makes a random challenge, stores it for 2 minutes, sends it.
2. Browser: asks the phone or key to create a passkey. The private key never leaves the device.
3. Browser: sends the public key and the signed answer back.
4. Server: takes the challenge out of its store (so it works once), checks origin and signature.
5. Server: stores credential ID, public key and algorithm next to the user. No password, nothing secret.
