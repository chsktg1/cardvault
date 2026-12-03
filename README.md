# CardVault

A payment card tokenization vault service in plain Java 21 (JDK only, no
dependencies), modelled on the shape of a Spring Boot microservice: REST
endpoints, a service layer, validation, and security controls around
detokenization.

## What it does

- **Tokenize** a PAN after Luhn validation (invalid PANs are rejected, 400).
  Tokens are random `tok_` + 24 alphanumeric characters.
- **Idempotent tokenization**: a keyed HMAC-SHA256 fingerprint of
  `merchantId + PAN` deduplicates — the same PAN for the same merchant returns
  the same token; a different merchant gets a different token.
- **Detokenize** only with a valid `X-Service-Credential` header **and** a
  non-blank `purpose` string in the request body.
- **Append-only audit log**: every detokenization attempt handled by the
  service (success, revoked, expired, not-found, no-purpose) appends an entry.
  Entries contain the masked PAN only.
- **Masked display**: first 6 / last 4 only (`411111******1111`). The middle
  digits are never written to the audit log or any response other than a
  successful, credentialed detokenization.
- **Expiry and revocation**: tokens carry a TTL (default 24h, overridable per
  request with `ttlSeconds`); expired tokens return 410, revoked tokens 403.
- Storage is an in-memory `ConcurrentHashMap` (by token and by fingerprint);
  token creation is serialised so concurrent tokenization of the same
  PAN + merchant yields exactly one token.

## REST API

| Method | Path | Auth | Notes |
|---|---|---|---|
| POST | `/v1/tokens` | — | `{pan, merchantId, ttlSeconds?}` → 201 `{token, maskedPan, merchantId, expiresAt}` |
| POST | `/v1/detokenize` | `X-Service-Credential` | `{token, purpose}` → 200 `{token, pan, maskedPan}` |
| DELETE | `/v1/tokens/{id}` | `X-Service-Credential` | Revokes the token |
| GET | `/v1/audit` | `X-Service-Credential` | Append-only audit entries (masked PANs) |
| GET | `/health` | — | `{"status":"UP"}` |

## Build & test

```bash
./build.sh   # compiles with javac and runs the hand-rolled test harness
```

The harness (`test/com/cardvault/CardVaultTests.java`) is a plain `main`
method with PASS/FAIL lines and a non-zero exit on any failure. Its HTTP
client shells out to `curl` (via `ProcessBuilder`) because this sandbox
blocks TCP connections originated by the JVM itself; the server is still
exercised over real HTTP end to end. It covers
Luhn valid/invalid, masking, token format, idempotent retokenization,
per-merchant separation, credential and purpose enforcement on detokenize,
an audit entry per detokenization, PAN absence from audit output, expiry,
revocation, and 16-thread concurrent tokenization yielding one token.

## Run the server

```bash
javac -d out $(find src -name '*.java')
CARDVAULT_HMAC_KEY=... CARDVAULT_SERVICE_CREDENTIAL=... PORT=8080 \
  java -cp out com.cardvault.CardVaultServer
```

## Honest limits

- **In-memory only** — all tokens and audit entries are lost on restart;
  there is no database, JPA/Hibernate layer, or replication.
- **Demo keys** — the HMAC key and service credential come from environment
  variables with insecure demo defaults (`demo-key-change-me`,
  `demo-service-credential`). There is no key management, rotation, HSM,
  OAuth/mTLS, or per-caller authorization beyond one shared credential.
- **NOT PCI compliant and not for real card data.** PANs are held in plain
  memory, there is no encryption at rest, no network TLS (plain
  `com.sun.net.httpserver`), no rate limiting, and no compliance controls.
  Educational / portfolio project only — never feed it a real card number.
- Hand-rolled minimal JSON parsing for flat request bodies; not a general
  JSON parser. No Spring Boot — the JDK HTTP server stands in for it to keep
  the project dependency-free.
