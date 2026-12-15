// The one live test (ONECLAW_SMOKE=1). About 15 API calls. Adds two key versions and retires the older one.
import { test } from "node:test";
import assert from "node:assert/strict";
import { carousel, retire, rotate } from "../src/keys.ts";

test("live: rotate, old token survives, retire, old token dies", { skip: process.env.ONECLAW_SMOKE !== "1" }, async () => {
  const ring = carousel(0);
  const k1 = await rotate(), alice = await ring.sign("alice");
  const k2 = await rotate(), bob = await ring.sign("bob");
  assert.notEqual(k1, k2);
  assert.equal((await ring.verify(alice)).sub, "alice");
  await retire(k1);
  await assert.rejects(ring.verify(alice), { code: "ERR_JWKS_NO_MATCHING_KEY" });
  assert.equal((await ring.verify(bob)).sub, "bob");
});
