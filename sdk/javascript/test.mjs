import assert from 'node:assert/strict';
import { OpenProofIdentity } from './openproof.js';

const storage = new Map();
globalThis.sessionStorage = {
  setItem: (key, value) => storage.set(key, value),
  getItem: key => storage.get(key) ?? null,
  removeItem: key => storage.delete(key),
};

const encode = bytes => Buffer.from(bytes).toString('base64url');
const jsonPart = value => encode(new TextEncoder().encode(JSON.stringify(value)));
const keyPair = await crypto.subtle.generateKey(
  { name: 'RSASSA-PKCS1-v1_5', modulusLength: 2048,
    publicExponent: new Uint8Array([1, 0, 1]), hash: 'SHA-256' },
  true, ['sign', 'verify']);
const publicJwk = await crypto.subtle.exportKey('jwk', keyPair.publicKey);
Object.assign(publicJwk, { kid: 'sdk-test-key', alg: 'RS256', use: 'sig' });

const signIdToken = async claims => {
  const header = jsonPart({ alg: 'RS256', typ: 'JWT', kid: publicJwk.kid });
  const payload = jsonPart(claims);
  const signingInput = `${header}.${payload}`;
  const signature = await crypto.subtle.sign(
    'RSASSA-PKCS1-v1_5', keyPair.privateKey,
    new TextEncoder().encode(signingInput));
  return `${signingInput}.${encode(signature)}`;
};

const issuer = 'https://identity.example';
const clientId = 'example-web';
const redirectUri = 'https://app.example.com/auth/callback';
const client = new OpenProofIdentity({
  issuer, clientId, redirectUri, scopes: ['openid', 'profile'],
});
for (const invalidIssuer of [
  'http://localhost.evil.example',
  'http://127.0.0.1.evil.example',
  'https://user:password@identity.example',
  'https://identity.example?issuer=other',
]) {
  assert.throws(() => new OpenProofIdentity({
    issuer: invalidIssuer, clientId, redirectUri, scopes: ['openid'],
  }), /Invalid OpenProof client configuration/);
}
for (const invalidRedirect of [
  'javascript:alert(1)',
  'data:text/html,callback',
  'file:///tmp/callback',
  'https://app.example.com/auth/callback#fragment',
  'http://example.com/oauth/callback',
  'http://localhost:3000/callback',
  'http://127.0.0.1/callback',
  'http://[::1]/callback',
  'ftp://example.com/callback',
  'HTTPS://app.example.com/callback',
  'https://app.example.com/callback\\invalid',
  'https://app.example.com/callback\\n',
  'http://127.0.0.1:0/callback',
  'http://127.0.0.1:65536/callback',
  'com.example.app:/oauth2redirect',
]) {
  assert.throws(() => new OpenProofIdentity({
    issuer, clientId, redirectUri: invalidRedirect, scopes: ['openid'],
  }), /Invalid OpenProof client configuration/);
}
for (const safeRedirect of [
  'https://app.example.com/auth/callback',
  'http://127.0.0.1:49152/oauth/callback',
  'http://[::1]:49152/oauth/callback',
]) {
  assert.equal(new OpenProofIdentity({
    issuer, clientId, redirectUri: safeRedirect,
  }).redirectUri, safeRedirect);
}

let tokenResponse;
let jwks = [publicJwk];
globalThis.fetch = async url => {
  if (String(url) === `${issuer}/oauth/token`) {
    return { ok: true, json: async () => tokenResponse };
  }
  if (String(url) === `${issuer}/.well-known/jwks.json`) {
    return { ok: true, json: async () => ({ keys: jwks }) };
  }
  throw new Error(`Unexpected test URL: ${url}`);
};

const begin = async () => {
  const url = await client.beginLogin();
  assert.equal(url.searchParams.get('response_type'), 'code');
  assert.equal(url.searchParams.get('code_challenge_method'), 'S256');
  assert.equal(url.searchParams.get('code_challenge').length, 43);
  const state = url.searchParams.get('state');
  const transaction = JSON.parse(storage.get(`openproof:${state}`));
  assert.ok(transaction.verifier);
  assert.ok(transaction.nonce);
  return { state, nonce: transaction.nonce };
};
const callback = state => `${redirectUri}?code=code&state=${state}&iss=${encodeURIComponent(issuer)}`;
const claims = (nonce, overrides = {}) => ({
  iss: issuer,
  aud: clientId,
  sub: 'identity-42',
  nonce,
  iat: Math.floor(Date.now() / 1000),
  exp: Math.floor(Date.now() / 1000) + 300,
  ...overrides,
});

const valid = await begin();
tokenResponse = {
  access_token: 'access-token',
  token_type: 'Bearer',
  expires_in: 300,
  id_token: await signIdToken(claims(valid.nonce)),
};
const accepted = await client.handleCallback(callback(valid.state));
assert.equal(accepted.id_token_claims.sub, 'identity-42');
assert.equal(storage.has(`openproof:${valid.state}`), false);

const authorizedParty = await begin();
tokenResponse = {
  access_token: 'access-token',
  id_token: await signIdToken(claims(authorizedParty.nonce, {
    aud: [clientId, 'other-client'], azp: clientId,
  })),
};
const acceptedAzp = await client.handleCallback(callback(authorizedParty.state));
assert.equal(acceptedAzp.id_token_claims.azp, clientId);

const issuerMismatch = await begin();
await assert.rejects(
  client.handleCallback(
    `${redirectUri}?code=code&state=${issuerMismatch.state}&iss=${encodeURIComponent('https://evil.example')}`,
  ),
  /Invalid OpenProof callback/,
);

for (const name of ['code', 'state', 'iss']) {
  const ambiguous = await begin();
  tokenResponse = {
    access_token: 'access-token',
    id_token: await signIdToken(claims(ambiguous.nonce)),
  };
  const duplicateUrl = new URL(callback(ambiguous.state));
  duplicateUrl.searchParams.append(name, duplicateUrl.searchParams.get(name));
  await assert.rejects(
    client.handleCallback(duplicateUrl.toString()),
    /Invalid OpenProof callback/,
  );
}

const nonceMismatch = await begin();
tokenResponse = {
  access_token: 'access-token',
  id_token: await signIdToken(claims('attacker-nonce')),
};
await assert.rejects(
  client.handleCallback(callback(nonceMismatch.state)),
  /Invalid OpenProof ID token/,
);

const expired = await begin();
tokenResponse = {
  access_token: 'access-token',
  id_token: await signIdToken(claims(expired.nonce, { exp: 1 })),
};
await assert.rejects(
  client.handleCallback(callback(expired.state)),
  /Invalid OpenProof ID token/,
);

for (const override of [
  { iss: 'https://evil.example' },
  { aud: 'other-client' },
  { aud: [clientId, 'other-client'] },
  { azp: 'other-client' },
  { aud: [clientId], azp: 'other-client' },
  { aud: [clientId, 'other-client'], azp: 'other-client' },
  { iat: Math.floor(Date.now() / 1000) + 600 },
  { at_hash: 'invalid-access-token-hash' },
]) {
  const boundary = await begin();
  tokenResponse = {
    access_token: 'access-token',
    id_token: await signIdToken(claims(boundary.nonce, override)),
  };
  await assert.rejects(
    client.handleCallback(callback(boundary.state)),
    /Invalid OpenProof ID token/,
  );
}

const ambiguousKey = await begin();
jwks = [publicJwk, { ...publicJwk }];
tokenResponse = {
  access_token: 'access-token',
  id_token: await signIdToken(claims(ambiguousKey.nonce)),
};
await assert.rejects(
  client.handleCallback(callback(ambiguousKey.state)),
  /Invalid OpenProof ID token/,
);
jwks = [publicJwk];

const badSignature = await begin();
const signed = await signIdToken(claims(badSignature.nonce));
const parts = signed.split('.');
const signature = Buffer.from(parts[2], 'base64url');
signature[0] ^= 0xff;
tokenResponse = {
  access_token: 'access-token',
  id_token: `${parts[0]}.${parts[1]}.${signature.toString('base64url')}`,
};
await assert.rejects(
  client.handleCallback(callback(badSignature.state)),
  /Invalid OpenProof ID token/,
);

const { ml_dsa65 } = await import('@noble/post-quantum/ml-dsa.js');
const pqKeys = ml_dsa65.keygen(crypto.getRandomValues(new Uint8Array(32)));
const pqJwk = { kty: 'AKP', alg: 'ML-DSA-65', use: 'sig',
  kid: 'sdk-test-pqc', pub: encode(pqKeys.publicKey) };
const pqClient = new OpenProofIdentity({
  issuer, clientId, redirectUri, idTokenSigningAlg: 'ML-DSA-65',
});
assert.throws(() => { pqClient.idTokenSigningAlg = 'RS256'; }, TypeError);
const beginPq = async () => {
  const url = await pqClient.beginLogin();
  const state = url.searchParams.get('state');
  return { state, nonce: JSON.parse(storage.get(`openproof:${state}`)).nonce };
};
const signPq = (nonce, overrides = {}) => {
  const input = `${jsonPart({ alg: 'ML-DSA-65', kid: pqJwk.kid, typ: 'JWT' })}.${jsonPart(claims(nonce, overrides))}`;
  return `${input}.${encode(ml_dsa65.sign(new TextEncoder().encode(input), pqKeys.secretKey))}`;
};
jwks = [publicJwk, pqJwk];
let pq = await beginPq();
tokenResponse = { access_token: 'test', id_token: signPq(pq.nonce) };
assert.equal((await pqClient.handleCallback(callback(pq.state))).id_token_claims.sub, 'identity-42');
for (const mode of ['tamper', 'audience', 'rsa-downgrade', 'duplicate-key', 'cross-alg-duplicate', 'invalid-key-ops', 'private-key', 'wrong-alg']) {
  pq = await beginPq();
  let idToken = signPq(pq.nonce, mode === 'audience' ? { aud: 'wrong' } : {});
  jwks = [publicJwk, pqJwk];
  if (mode === 'tamper') {
    const parts = idToken.split('.');
    const sig = Buffer.from(parts[2], 'base64url');
    sig[0] ^= 1;
    idToken = `${parts[0]}.${parts[1]}.${encode(sig)}`;
  }
  if (mode === 'rsa-downgrade') idToken = await signIdToken(claims(pq.nonce));
  if (mode === 'duplicate-key') jwks.push({ ...pqJwk });
  if (mode === 'cross-alg-duplicate') jwks.push({ ...publicJwk, kid: pqJwk.kid });
  if (mode === 'invalid-key-ops') jwks = [{ ...pqJwk, key_ops: ['sign', 'verify'] }];
  if (mode === 'private-key') jwks = [{ ...pqJwk, priv: 'not-public' }];
  if (mode === 'wrong-alg') jwks = [{ ...pqJwk, alg: 'ML-DSA-44' }];
  tokenResponse = { access_token: 'test', id_token: idToken };
  await assert.rejects(pqClient.handleCallback(callback(pq.state)), /Invalid OpenProof ID token/);
}
const legacy = await begin();
jwks = [publicJwk, pqJwk];
tokenResponse = { access_token: 'test', id_token: signPq(legacy.nonce) };
await assert.rejects(client.handleCallback(callback(legacy.state)), /Invalid OpenProof ID token/);
console.log('OpenProof JavaScript SDK tests passed (RS256 and ML-DSA-65/PQC)');
