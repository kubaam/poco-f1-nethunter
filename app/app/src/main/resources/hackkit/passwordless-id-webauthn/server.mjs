import { server } from "@passwordless-id/webauthn";

const LIFETIME_MS = 120_000;
const pending = new Map(); // challenge -> expiry. Use your database when you run more than one server.

export function newChallenge(now = Date.now()) {
  const challenge = server.randomChallenge();
  pending.set(challenge, now + LIFETIME_MS);
  return challenge;
}

/** Works once, and only before it expires. */
export function takeChallenge(challenge, now = Date.now()) {
  const expiry = pending.get(challenge);
  pending.delete(challenge);
  return expiry !== undefined && now < expiry;
}

export async function finishRegistration(registration, origin) {
  const { challenge } = JSON.parse(Buffer.from(registration.response.clientDataJSON, "base64url").toString("utf8"));
  if (!takeChallenge(challenge)) throw new Error("Unknown, used or expired challenge");
  const { credential } = await server.verifyRegistration(registration, { challenge, origin });
  return credential; // store: id, publicKey, algorithm
}
