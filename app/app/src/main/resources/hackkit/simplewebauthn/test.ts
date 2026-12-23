// A mock passkey: a real P-256 key that signs the same bytes an authenticator would.
import assert from "node:assert/strict";
import { createHash, generateKeyPairSync, sign } from "node:crypto";
import type { AuthenticationResponseJSON, WebAuthnCredential } from "@simplewebauthn/server";
import { cancelSignIn, finishSignIn, ORIGIN, RP_ID, startSignIn } from "./sign-in.ts";

const { privateKey, publicKey } = generateKeyPairSync("ec", { namedCurve: "P-256" });
const jwk = publicKey.export({ format: "jwk" });
const cosePublicKey = Buffer.concat([
  Buffer.from("a5010203262001215820", "hex"), Buffer.from(jwk.x as string, "base64url"),
  Buffer.from("225820", "hex"), Buffer.from(jwk.y as string, "base64url"),
]);
const id = Buffer.from("mock-credential").toString("base64url");
const credential: WebAuthnCredential = { id, publicKey: new Uint8Array(cosePublicKey), counter: 0 };

function mockPasskey(challenge: string, origin: string): AuthenticationResponseJSON {
  const clientData = Buffer.from(JSON.stringify({ type: "webauthn.get", challenge, origin, crossOrigin: false }));
  const authenticatorData = Buffer.concat([
    createHash("sha256").update(RP_ID).digest(), Buffer.from([0x05]), Buffer.from([0, 0, 0, 1]),
  ]);
  const signed = Buffer.concat([authenticatorData, createHash("sha256").update(clientData).digest()]);
  return {
    id, rawId: id, type: "public-key", clientExtensionResults: {},
    response: {
      clientDataJSON: clientData.toString("base64url"),
      authenticatorData: authenticatorData.toString("base64url"),
      signature: sign("sha256", signed, privateKey).toString("base64url"),
    },
  };
}

const good = mockPasskey((await startSignIn("s1", credential)).challenge, ORIGIN);
assert.equal(await finishSignIn("s1", good, credential), 1);
console.log("Correct passkey: signed in");

await assert.rejects(finishSignIn("s1", good, credential), /No sign-in/);
console.log("Same answer again: refused");

const phishing = mockPasskey((await startSignIn("s2", credential)).challenge, "https://examp1e.com");
await assert.rejects(finishSignIn("s2", phishing, credential), /origin/i);
console.log("Look-alike site: refused");

await startSignIn("s3", credential);
console.log(cancelSignIn("s3"));
