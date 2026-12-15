// A minimal auth server:  POST /login {"user":"alice"}   GET /me   GET /.well-known/jwks.json
import { createServer, type Server } from "node:http";
import { errors } from "jose";
import { carousel } from "./keys.ts";
import { main } from "./lib.ts";

export function app(ttlMs: number): Server {
  const ring = carousel(ttlMs);
  return createServer(async (req, res) => {
    const send = (status: number, body: unknown) => { res.writeHead(status, { "content-type": "application/json" }); res.end(JSON.stringify(body) + "\n"); };
    try {
      if (req.method === "GET" && req.url === "/.well-known/jwks.json") return send(200, await ring.jwks());
      if (req.method === "GET" && req.url === "/me") {
        const { sub } = await ring.verify(req.headers.authorization?.replace(/^Bearer /, "") ?? "");
        return send(200, { hello: sub });
      }
      if (req.method === "POST" && req.url === "/login") {
        let body = "";
        for await (const chunk of req) if ((body += chunk).length > 1000) return send(413, { error: "too long" });
        const user: unknown = JSON.parse(body)?.user;
        if (typeof user !== "string" || !/^[a-z]{1,30}$/.test(user)) return send(400, { error: "user must be 1-30 lowercase letters" });
        // shortcut: no password check, this demo is about the keys. Add real login before using it.
        return send(200, { token: await ring.sign(user) });
      }
      send(404, { error: "not found" });
    } catch (e) {
      if (e instanceof errors.JWKSNoMatchingKey) return send(401, { error: "signing key retired, log in again" });
      if (e instanceof errors.JOSEError) return send(401, { error: "invalid token" });
      if (e instanceof SyntaxError) return send(400, { error: "not JSON" });
      console.error((e as Error).message);
      send(503, { error: "key store unavailable" });
    }
  });
}

main(import.meta.url, async () => {
  const ttl = Number(process.env.KEY_TTL_SECONDS ?? 30);
  if (!(ttl >= 1)) throw new Error("KEY_TTL_SECONDS must be at least 1");
  app(ttl * 1000).listen(4242, "127.0.0.1", () => console.log(`auth server on http://127.0.0.1:4242, keys re-read from 1Claw every ${ttl} s at most`));
  return new Promise(() => {});
});
