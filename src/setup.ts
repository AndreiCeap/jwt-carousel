// One-time setup with the human key: a vault, one scoped agent, one policy. Agent key goes to .env, never to the screen.
import { existsSync, readFileSync, writeFileSync } from "node:fs";
import { client, must } from "./lib.ts";

export type Plan = { vault: string; agent: string; description: string; grant?: { pattern: string; permissions: string[] } };

export async function provision(plan: Plan, envFile = ".env", log: (s: string) => void = console.log): Promise<void> {
  const old = existsSync(envFile) ? readFileSync(envFile, "utf8") : "";
  if (/^ONECLAW_AGENT_API_KEY=ocv_/m.test(old)) throw new Error(`${envFile} already has an agent key. Setup already ran.`);
  const c = client("ONECLAW_API_KEY");
  const { vaults } = must(await c.vault.list(), "list vaults");
  const vault = vaults.find((v) => v.name === plan.vault) ?? must(await c.vault.create({ name: plan.vault }), "create vault");
  // skip_default_policy: otherwise 1Claw also binds the agent to the `default` vault.
  const made = must(
    await c.agents.create({ name: plan.agent, description: plan.description, token_ttl_seconds: 300, vault_ids: [vault.id], skip_default_policy: true }),
    "create agent",
  );
  if (!made.api_key) throw new Error("1Claw created the agent without an API key");
  // Save the key first: it is shown once, so a failed grant below must not lose it.
  const kept = old.replace(/^ONECLAW_(AGENT_API_KEY|AGENT_ID|VAULT_ID)=.*\n?/gm, "");
  writeFileSync(envFile, `${kept}${kept && !kept.endsWith("\n") ? "\n" : ""}ONECLAW_VAULT_ID=${vault.id}\nONECLAW_AGENT_ID=${made.agent.id}\nONECLAW_AGENT_API_KEY=${made.api_key}\n`, { mode: 0o600 });
  const g = plan.grant;
  if (g) must(await c.access.grantAgent(vault.id, made.agent.id, g.permissions, { secretPathPattern: g.pattern }), "grant policy");
  log(`vault ${plan.vault}, agent ${plan.agent}: ${g ? `${g.permissions.join("+")} on ${g.pattern}` : "no access yet"}, 300 s tokens. Key saved to ${envFile}, not printed.`);
}
