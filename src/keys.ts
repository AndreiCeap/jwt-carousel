// One vault secret, many versions. The 1Claw version number IS the JWT `kid`.
import { createLocalJWKSet, exportJWK, exportPKCS8, generateKeyPair, importPKCS8, jwtVerify, SignJWT, type JWK, type JWTPayload } from "jose";
import { client, env, must, uuid } from "./lib.ts";

export const KEY_PATH = "jwt/signing-key";
const ALG = "ES256", ISSUER = "jwt-carousel";
const vaultId = () => uuid(env("ONECLAW_VAULT_ID"), "ONECLAW_VAULT_ID");
export type KeyInfo = { kid: string; active: boolean; created_at: string; jwk: JWK };

/** Human key. A new key pair becomes the next version. The public half goes into the metadata. */
export async function rotate(): Promise<string> {
  const { privateKey, publicKey } = await generateKeyPair(ALG, { extractable: true });
  const jwk = await exportJWK(publicKey);
  const saved = must(await client("ONECLAW_API_KEY").secrets.set(vaultId(), KEY_PATH, await exportPKCS8(privateKey), { type: "private_key", metadata: { jwk } }), "store key");
  return String(saved.version);
}

/** Human key. 1Claw refuses to serve a disabled version again, but keeps it in the audit trail. */
export async function retire(kid: string): Promise<void> {
  const keys = (await listKeys("ONECLAW_API_KEY")).filter((k) => k.active);
  if (!keys.some((k) => k.kid === kid)) throw new Error(`no active key ${kid}`);
  if (keys[0].kid === kid) throw new Error(`key ${kid} is the one signing right now. Rotate first`);
  must(await client("ONECLAW_API_KEY").secrets.disableVersion(vaultId(), KEY_PATH, Number(kid)), `retire key ${kid}`);
}

/** Newest first. Metadata only: no private key is read to build the public key set. */
export async function listKeys(as: "ONECLAW_API_KEY" | "ONECLAW_AGENT_API_KEY" = "ONECLAW_AGENT_API_KEY"): Promise<KeyInfo[]> {
  const { versions } = must(await client(as).secrets.listVersions(vaultId(), KEY_PATH), "list key versions");
  return (versions as { version: number; created_at: string; is_disabled?: boolean; metadata?: { jwk?: JWK } }[])
    .map((v) => ({ kid: String(v.version), active: !v.is_disabled, created_at: v.created_at, jwk: { ...v.metadata?.jwk, kid: String(v.version), alg: ALG, use: "sig" } as JWK }))
    .filter((k) => k.jwk.kty)
    .sort((a, b) => Number(b.kid) - Number(a.kid));
}

/** Sign and verify with whatever the vault says now, cached for `ttlMs`. Rotation needs no deploy and no restart. */
export function carousel(ttlMs: number) {
  let cached: { at: number; keys: KeyInfo[] } | undefined;
  const signers = new Map<string, CryptoKey>();
  const active = async () => {
    if (!cached || Date.now() - cached.at >= ttlMs) cached = { at: Date.now(), keys: (await listKeys()).filter((k) => k.active) };
    return cached.keys;
  };
  return {
    jwks: async () => ({ keys: (await active()).map((k) => k.jwk) }),
    async sign(sub: string): Promise<string> {
      const newest = (await active())[0];
      if (!newest) throw new Error("no signing key yet: npm run rotate");
      let key = signers.get(newest.kid);
      if (!key) {
        const secret = must(await client("ONECLAW_AGENT_API_KEY").secrets.getVersion(vaultId(), KEY_PATH, Number(newest.kid)), `read key ${newest.kid}`);
        key = await importPKCS8(secret.value, ALG);
        signers.clear(); // only the current private key stays in memory
        signers.set(newest.kid, key);
      }
      return new SignJWT().setProtectedHeader({ alg: ALG, kid: newest.kid }).setSubject(sub).setIssuer(ISSUER).setIssuedAt().setExpirationTime("1h").sign(key);
    },
    async verify(token: string): Promise<JWTPayload> {
      const { payload } = await jwtVerify(token, createLocalJWKSet({ keys: (await active()).map((k) => k.jwk) }), { issuer: ISSUER, algorithms: [ALG] });
      return payload;
    },
  };
}
