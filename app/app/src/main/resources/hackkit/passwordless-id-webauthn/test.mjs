import assert from "node:assert/strict";
import { finishRegistration, newChallenge, takeChallenge } from "./server.mjs";

const once = newChallenge();
assert.equal(takeChallenge(once), true);
assert.equal(takeChallenge(once), false);
console.log("A challenge works once");

assert.equal(takeChallenge(newChallenge(0), 120_000), false);
console.log("A challenge expires after 2 minutes");

const clientDataJSON = Buffer.from(JSON.stringify({ challenge: "made-up" })).toString("base64url");
await assert.rejects(finishRegistration({ response: { clientDataJSON } }, "https://example.com"), /Unknown/);
console.log("An invented challenge is refused");
