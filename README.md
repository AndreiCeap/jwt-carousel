# jwt-carousel

> **Threat:** your JWT signing key leaks. **Result:** rotate in one command, retire the old key, and only the tokens it signed die. No deploy, no restart.

**JWT key rotation where the [1Claw](https://1claw.co) secret version is the `kid`.** Every `rotate` writes a new version of one secret. The auth server signs with the newest and verifies with every version that is still active. When the grace period is over, you disable the old version.

![jwt-carousel demo: rotate keeps everyone logged in, retire kills only the old key's tokens](docs/demo.gif)

## How 1Claw is used

| What | File | 1Claw endpoint |
|---|---|---|
| Rotate: a new private key is the next version, its public half goes in the metadata | `src/keys.ts` `rotate` | `PUT /v1/vaults/:id/secrets/jwt/signing-key` |
| Build the JWKS from metadata, without reading a private key | `src/keys.ts` `listKeys` | `GET /v1/vaults/:id/secret-versions/jwt/signing-key` |
| Sign: read the newest private key, once per rotation | `src/keys.ts` `sign` | `GET /v1/vaults/:id/secret-version/jwt/signing-key/<kid>` |
| Retire: 1Claw stops serving that version | `src/keys.ts` `retire` | `POST /v1/vaults/:id/secret-version-disable/jwt/signing-key/<kid>` |
| The server's agent: read-only on `jwt/**`, so it cannot rotate or retire | `src/setup.ts` | `POST /v1/agents`, `POST /v1/vaults/:id/policies` |

## Run it

```bash
npm install
cp .env.example .env            # your human 1ck_ key, for setup, rotate and retire
npm run setup
npm run rotate                  # kid 1
npm run serve                   # POST /login, GET /me, GET /.well-known/jwks.json

npm run rotate                  # kid 2 signs, kid 1 still verifies
npm run retire -- 1             # kid 1 tokens now get a 401
npm run keys
```

The server re-reads the key list at most every `KEY_TTL_SECONDS` (default 30). That is also how long a retired key can keep working.

`POST /login` has no password check: this repo is about the keys, so put your own login in front. The key that signs right now cannot be retired: rotate first. Tokens are ES256 and checked with [`jose`](https://github.com/panva/jose).

## Tests

```bash
npm test          # old tokens survive a rotation, retire kills the right ones, forged and alg=none refused
npm run smoke     # one live rotate and retire
```

Needs Node 22.18+. MIT.
