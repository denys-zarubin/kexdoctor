import jwt from "jsonwebtoken";

export function issue(claims: object, key: string): string {
  return jwt.sign(claims, key, { algorithm: "RS256", expiresIn: "1h" });
}

export async function pair() {
  return crypto.subtle.generateKey({ name: "ECDH", namedCurve: "P-256" }, false, ["deriveBits"]);
}
