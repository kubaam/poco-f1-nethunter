# Release audit
- [ ] The hash of the file equals the hash inside the log entry
- [ ] The signer identity is the release workflow, not a person
- [ ] The log time is before the release time
- Keep: file hash, signature bundle, log index, entry UUID, the inclusion proof and who checked it
- Record missing: stop the release, ask the release owner, sign again. Do not add the record later by hand.
