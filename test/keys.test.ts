import { test, beforeEach } from "node:test";
import assert from "node:assert/strict";
import { decodeProtectedHeader, SignJWT, generateKeyPair } from "jose";
import { mockApi, VAULT } from "./mock.ts";
import { carousel, listKeys, retire, rotate } from "../src/keys.ts";

// A fake versioned secret behind the fake API.
type V = { version: number; value: string; metadata: unknown; created_at: string; is_disabled: boolean };
let store: V[], calls: { key: string; body: any }[];
const P = `/v1/vaults/${VAULT}`;
beforeEach(() => {
  store = [];
  const routes: Record<string, (b: any) => [number, unknown]> = {
    [`PUT ${P}/secrets/jwt/signing-key`]: (b) => { store.push({ version: store.length + 1, value: b.value, metadata: b.metadata, created_at: "2026-12-15T00:00:00Z", is_disabled: false }); return [200, { version: store.length }]; },
    [`GET ${P}/secret-versions/jwt/signing-key`]: () => [200, { versions: store.map(({ value, ...m }) => m) }],
  };
  for (const n of [1, 2, 3]) {
    routes[`GET ${P}/secret-version/jwt/signing-key/${n}`] = () => (store[n - 1].is_disabled ? [410, { detail: "disabled" }] : [200, store[n - 1]]);
    routes[`POST ${P}/secret-version-disable/jwt/signing-key/${n}`] = () => { store[n - 1].is_disabled = true; return [200, {}]; };
  }
  calls = mockApi(routes);
});
const reads = () => calls.filter((c) => c.key.includes("/secret-version/") && c.key.startsWith("GET")).length;

test("the vault version is the kid, and old tokens survive a rotation", async () => {
  assert.equal(await rotate(), "1");
  const ring = carousel(0);
  const alice = await ring.sign("alice");
  assert.equal(decodeProtectedHeader(alice).kid, "1");
  assert.equal(await rotate(), "2");
  const bob = await ring.sign("bob");
  assert.equal(decodeProtectedHeader(bob).kid, "2");
  assert.equal((await ring.verify(alice)).sub, "alice");
  assert.equal((await ring.verify(bob)).sub, "bob");
});

test("retiring a key kills its tokens and only its tokens", async () => {
  await rotate();
  const ring = carousel(0), alice = await ring.sign("alice");
  await rotate();
  const bob = await ring.sign("bob");
  await retire("1");
  await assert.rejects(ring.verify(alice), { code: "ERR_JWKS_NO_MATCHING_KEY" });
  assert.equal((await ring.verify(bob)).sub, "bob");
});

test("the key that signs now cannot be retired, nor one that does not exist", async () => {
  await rotate();
  await assert.rejects(retire("1"), /Rotate first/);
  await assert.rejects(retire("9"), /no active key 9/);
});

test("JWKS has public halves only and reads no private key", async () => {
  await rotate(); await rotate();
  const { keys } = await carousel(0).jwks();
  assert.deepEqual(keys.map((k) => k.kid), ["2", "1"]);
  assert.ok(keys.every((k) => k.d === undefined && k.x && k.y));
  assert.equal(reads(), 0);
});

test("the private key is read once per rotation, not once per token", async () => {
  await rotate();
  const ring = carousel(60_000);
  for (const u of ["a", "b", "c"]) await ring.sign(u);
  assert.equal(reads(), 1);
});

test("a forged token with a known kid, and alg none, are refused", async () => {
  await rotate();
  const { privateKey } = await generateKeyPair("ES256");
  const forged = await new SignJWT().setProtectedHeader({ alg: "ES256", kid: "1" }).setIssuer("jwt-carousel").setExpirationTime("1h").sign(privateKey);
  await assert.rejects(carousel(0).verify(forged), { code: "ERR_JWS_SIGNATURE_VERIFICATION_FAILED" });
  const none = `${Buffer.from('{"alg":"none","kid":"1"}').toString("base64url")}.${Buffer.from('{"sub":"root"}').toString("base64url")}.`;
  await assert.rejects(carousel(0).verify(none));
  assert.equal((await listKeys()).length, 1);
});
