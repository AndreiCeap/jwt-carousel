// The human side:  npm run setup | npm run rotate | npm run retire -- <kid> | npm run keys
import { listKeys, retire, rotate } from "./keys.ts";
import { main } from "./lib.ts";
import { provision } from "./setup.ts";

main(import.meta.url, async ([cmd, kid]) => {
  if (cmd === "setup") await provision({ vault: "jwt-carousel", agent: "jwt-carousel", description: "Auth server: reads the signing key", grant: { pattern: "jwt/**", permissions: ["read"] } });
  else if (cmd === "rotate") console.log(`new signing key: kid ${await rotate()}`);
  else if (cmd === "retire" && kid) { await retire(kid); console.log(`kid ${kid} retired: 1Claw will not serve it again`); }
  else if (cmd === "keys") for (const [i, k] of (await listKeys("ONECLAW_API_KEY")).entries()) console.log(`kid ${k.kid}  ${!k.active ? "retired" : i === 0 ? "signing" : "verify only"}  ${k.created_at.slice(0, 19)}`);
  else throw new Error("usage: setup | rotate | retire <kid> | keys");
  return 0;
});
