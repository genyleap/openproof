# Post-Quantum Cryptography (PQC) in OpenProof Protocol (OPP)

OPP adds an opt-in post-quantum identity-token signing path based on FIPS 204
Pure ML-DSA-65 and RFC 9964. The TLS transport can independently use the
hybrid X25519MLKEM768 key agreement. Neither replaces the other; enabling
these features does not imply that all OPP cryptographic operations or
certificate signatures are quantum-resistant.

## Identity tokens

RS256 remains the default. ML-DSA-65 is restricted to an explicit,
operator-controlled client allowlist. A client on that list must receive
ML-DSA-65 or an error; a signing failure cannot fall back to RSA. Other clients
continue receiving RS256. JARM, DPoP and third-party identity providers are
unchanged. This is an operator-managed policy, not arbitrary algorithm
negotiation by an untrusted token request.

Published 1.2.0 packages are built with an isolated OpenSSL 3.5.9 runtime.
Use an OpenSSL 3.5+ provider supporting ML-DSA-65. The default legacy build
can still use OpenSSL 3.0, but must fail startup if PQC is configured without
the required provider. Generate an operator-owned, independently protected
key; do not copy a private key into a repository or a log:

```sh
umask 077
openssl genpkey -algorithm ML-DSA-65 -out oidc-pqc-private.pem
```

Add these fields to the existing enabled `[oidc]` section, keeping its RSA
key and ID:

```toml
pqc_key_id = "openproof-mldsa65-1"
pqc_signing_key = "file:/run/secrets/openproof-oidc-pqc.pem"
pqc_clients = ["registered-pqc-client-id"]
```

Use the actual registered client identifier. Keep key IDs unique across
active and previous keys. Discovery advertises ML-DSA-65 only when enabled;
JWKS publishes its RFC 9964 AKP public key and never its private material.
For rotation, export only the retiring public key with `openssl pkey -in old.pem -pubout -out <old-kid>.pem` into the configured `previous_signing_keys_directory`. Configure a new private key and distinct `pqc_key_id`, then restart. Keep the retired public key available for at least the maximum outstanding ID-token lifetime, clock skew and JWKS cache interval. Never store private keys in that directory. The loader supports both RS256 and ML-DSA-65 public PEMs.

JavaScript SDK clients opt in explicitly:

```js
const identity = new OpenProofIdentity({
  issuer: "https://identity.example.com",
  clientId: "registered-pqc-client-id",
  redirectUri: "https://app.example.com/callback",
  idTokenSigningAlg: "ML-DSA-65",
});
```

Use a package-aware bundler for the lazy-loaded ML-DSA verification dependency.
The SDK pins the expected signing algorithm, rejects downgrade to RSA and
does not accept private AKP JWK material. It fails closed on ML-DSA tokens
containing at_hash until a corresponding OIDC hash profile is supported.
The current issuer does not emit at_hash. RS256 verification is unchanged.

## HTTPS transport

The built-in OPP listener remains plaintext loopback behind its trusted TLS
terminator. Upgrade that terminator separately; an upgrade of OPP's own
OpenSSL does not upgrade Nginx or a CDN.

Use the strict staging policy in deploy/nginx-pqc.conf.example and verify a
fresh TLS 1.3 connection with certificate and hostname validation:

```sh
openssl s_client -connect staging.example.com:443 \
  -servername staging.example.com -verify_hostname staging.example.com \
  -verify_return_error -tls1_3 -groups X25519MLKEM768 -no_ticket -brief
```

Require the negotiated group X25519MLKEM768 and a successful OPP response.
Repeat using X25519 alone (must fail for strict staging) and an incorrect
verification hostname (must fail). Test each TLS hop independently if a CDN
or another proxy is present. Do not apply the staging configuration directly
to production.

## Qualification

Run the SDK tests with `npm ci && npm test` from sdk/javascript. Verify both
algorithms and negative tests (tamper, audience mismatch, algorithm downgrade,
ambiguous keys, private key fields). Native issuer and SDK interoperability, key rollover and signing percentiles are exercised by the dedicated PQC qualification workflow. The strict TLS fixture verifies hybrid negotiation separately; qualification of the actual deployed TLS terminator and broader regression checks are required before production activation.
