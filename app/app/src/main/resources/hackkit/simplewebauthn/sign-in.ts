import {
  generateAuthenticationOptions,
  verifyAuthenticationResponse,
  type AuthenticationResponseJSON,
  type WebAuthnCredential,
} from "@simplewebauthn/server";

export const RP_ID = "example.com";
export const ORIGIN = "https://example.com";

const challenges = new Map<string, string>(); // session -> challenge. Use your session store in production.

export async function startSignIn(session: string, credential: WebAuthnCredential) {
  const options = await generateAuthenticationOptions({
    rpID: RP_ID,
    allowCredentials: [{ id: credential.id }],
    userVerification: "required",
  });
  challenges.set(session, options.challenge);
  return options;
}

/** The person closed the passkey window. Nothing is broken, they can simply try again. */
export function cancelSignIn(session: string): string {
  challenges.delete(session);
  return "Sign-in cancelled. You can try again or use another device.";
}

export async function finishSignIn(session: string, response: AuthenticationResponseJSON, credential: WebAuthnCredential) {
  const expectedChallenge = challenges.get(session);
  challenges.delete(session); // single use, also when the check below fails
  if (!expectedChallenge) throw new Error("No sign-in in progress");
  const { verified, authenticationInfo } = await verifyAuthenticationResponse({
    response,
    expectedChallenge,
    expectedOrigin: ORIGIN,
    expectedRPID: RP_ID,
    credential,
    requireUserVerification: true,
  });
  if (!verified) throw new Error("Passkey not accepted");
  return authenticationInfo.newCounter; // store it next to the credential
}
