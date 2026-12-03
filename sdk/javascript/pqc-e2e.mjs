// Verify actual OPP-issued tokens through the official SDK callback path.
// Only the already-completed HTTP exchange and fetched public JWKS are replayed.
import assert from "node:assert/strict";
import { OpenProofIdentity } from "./openproof.js";
import { ml_dsa65 } from "@noble/post-quantum/ml-dsa.js";

export async function verifyIssuedPqcToken(tokens, transaction, jwks) {
  const { issuer, clientId, nonce, verifier, state, callback, redirectUri } = transaction;
  const savedFetch = globalThis.fetch;
  const savedStorage = Object.getOwnPropertyDescriptor(globalThis, "sessionStorage");
  const transactions = new Map();
  Object.defineProperty(globalThis, "sessionStorage", {
    configurable: true,
    value: {
      getItem: k => transactions.get(k) ?? null,
      setItem: (k, v) => transactions.set(k, v),
      removeItem: k => transactions.delete(k),
    },
  });
  try {
    const [h, p, s] = tokens.id_token.split(".");
    const header = JSON.parse(Buffer.from(h, "base64url"));
    assert.equal(header.alg, "ML-DSA-65");
    const publicKey = Buffer.from(jwks.keys.find(k => k.kid === header.kid).pub, "base64url");
    const signature = Buffer.from(s, "base64url");
    const input = Buffer.from(h + "." + p);
    assert.equal(signature.length, 3309);
    assert.ok(ml_dsa65.verify(signature, input, publicKey));
    const run = async (idToken, algorithm = "ML-DSA-65", audience = clientId) => {
      const sdk = new OpenProofIdentity({ issuer, clientId: audience, redirectUri, idTokenSigningAlg: algorithm });
      transactions.set("openproof:" + state, JSON.stringify({ verifier, nonce }));
      globalThis.fetch = async (url, options) => {
        if (String(url) === issuer + "/oauth/token") {
          assert.equal(options.body.get("client_id"), audience);
          return Response.json({ ...tokens, id_token: idToken });
        }
        if (String(url) === issuer + "/.well-known/jwks.json") return Response.json(jwks);
        throw new Error("Unexpected SDK request");
      };
      return sdk.handleCallback(callback.href);
    };
    const verified = await run(tokens.id_token);
    assert.equal(verified.id_token_claims.aud, clientId);
    assert.equal(verified.id_token_claims.nonce, nonce);
    assert.equal(verified.id_token_claims.iss, issuer);
    const corrupted = Buffer.from(signature);
    corrupted[0] ^= 1;
    await assert.rejects(run(h + "." + p + "." + corrupted.toString("base64url")), /Invalid OpenProof ID token/);
    await assert.rejects(run(tokens.id_token, "ML-DSA-65", clientId + "-wrong"), /Invalid OpenProof ID token/);
    await assert.rejects(run(tokens.id_token, "RS256"), /Invalid OpenProof ID token/);
    const samples = [];
    for (let i = 0; i < 30; i++) assert.ok(ml_dsa65.verify(signature, input, publicKey));
    for (let i = 0; i < 300; i++) {
      const start = performance.now();
      assert.ok(ml_dsa65.verify(signature, input, publicKey));
      samples.push((performance.now() - start) * 1000);
    }
    samples.sort((a,b) => a-b);
    const percentile = p => samples[Math.ceil(p * samples.length)-1];
    console.log(JSON.stringify({benchmark:"OPP issued ML-DSA-65 token verification (JavaScript)",unit:"us",samples:samples.length,p50:percentile(.5),p95:percentile(.95),p99:percentile(.99),jwtBytes:Buffer.byteLength(tokens.id_token)}));
    return { header, claims: verified.id_token_claims };
  } finally {
    globalThis.fetch = savedFetch;
    if (savedStorage) Object.defineProperty(globalThis, "sessionStorage", savedStorage);
    else delete globalThis.sessionStorage;
  }
}
