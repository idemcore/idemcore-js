// Trusted Ed25519 public keys (JWK) for receipt signatures.
import { b64u, b64uDecode, hex, sha256, subtle } from "./bytes.js";

export interface Jwk { kty: string; crv: string; x: string; kid?: string }
export interface TrustedKey { keyId: string; jwk: Jwk; source: string; verify(sig: Uint8Array, msg: Uint8Array): Promise<boolean>;
  /** Transition-profile warnings for this key (T-6: the key value is not canonical base64url). Absent or empty when there are none. */
  warnings?: string[] }

export async function keyIdFor(raw: Uint8Array): Promise<string> {
  return "ed25519:" + hex((await sha256(raw)).slice(0, 8));
}

/** JWK members that hold private or secret key material (OKP and EC "d", RSA "d p q dp dq qi oth", symmetric "k"). */
const PRIVATE_MEMBERS = ["d", "p", "q", "dp", "dq", "qi", "oth", "k"];

export async function importJwk(jwk: Jwk, source: string): Promise<TrustedKey> {
  // A trusted-key list holds public keys. Refuse a key object that carries a private component, and never put its content in the message.
  if (jwk && typeof jwk === "object" && PRIVATE_MEMBERS.some((m) => Object.prototype.hasOwnProperty.call(jwk, m)))
    throw new Error("key object carries a private component; load the public key instead");
  if (jwk?.kty !== "OKP" || jwk?.crv !== "Ed25519" || typeof jwk.x !== "string") throw new Error("not an Ed25519 public JWK");
  const raw = b64uDecode(jwk.x);
  if (raw.length !== 32) throw new Error("Ed25519 public key must be 32 bytes");
  const keyId = await keyIdFor(raw);
  // kid may be absent; when it is present it must match the key bytes.
  if (Object.prototype.hasOwnProperty.call(jwk, "kid") && jwk.kid !== keyId) throw new Error("kid " + String(jwk.kid) + " does not match key bytes (" + keyId + ")");
  const warnings: string[] = [];
  if (b64u(raw) !== jwk.x) warnings.push("T-6: the key value x is not canonical base64url (rejected from 1.0.0)");
  const pk = await (await subtle()).importKey("raw", raw as BufferSource, { name: "Ed25519" }, false, ["verify"]);
  return {
    keyId, jwk: { kty: "OKP", crv: "Ed25519", x: jwk.x, kid: keyId }, source, warnings,
    verify: async (sig, msg) => { try { return await (await subtle()).verify({ name: "Ed25519" }, pk, sig as BufferSource, msg as BufferSource); } catch { return false; } },
  };
}

/** Transition-profile warnings of a loaded key set: T-7 when it holds no key, then the warning of each key (T-6: a key value that is not canonical base64url). */
export function keySetWarnings(keys: readonly TrustedKey[]): string[] {
  const out: string[] = [];
  if (keys.length === 0) out.push("T-7: the key set has no key (rejected from 1.0.0)");
  for (const k of keys) out.push(...(k.warnings ?? []));
  return out;
}

/** Accepts a JWK, an array of JWKs, or a JWKS ({ keys: [...] }). */
export async function importKeySet(data: unknown, source: string): Promise<TrustedKey[]> {
  const list = Array.isArray(data) ? data : (data && typeof data === "object" && Array.isArray((data as { keys?: unknown }).keys))
    ? (data as { keys: unknown[] }).keys : [data];
  return Promise.all(list.map((j) => importJwk(j as Jwk, source)));
}
