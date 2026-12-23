# Encrypted handoff
1. Every recipient sends their public key (`age1...`). Confirm it by phone, not in the same chat.
2. Put the keys into `recipients.txt`, one per line, with a `# name` comment.
3. Rehearse with a dummy file: encrypt, send, ask each person to decrypt it.
4. Someone leaves: remove their line and encrypt new files again. Old files they already have stay readable to them.
