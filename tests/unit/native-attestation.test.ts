import test from 'node:test';
import assert from 'node:assert/strict';
import {
  CoreErrorCode,
  P256NativeAttestationVerifier,
  createNativeAttestationNonce,
  serializeNativeAttestationPayload,
  type NativeAttestationContext,
  type NativeAttestationEvidence,
  type NativeAttestationPayload,
} from '../../core';

function asArrayBuffer(bytes: Uint8Array): ArrayBuffer {
  return bytes.buffer.slice(bytes.byteOffset, bytes.byteOffset + bytes.byteLength) as ArrayBuffer;
}

function base64Url(bytes: Uint8Array): string {
  let binary = '';
  for (const byte of bytes) binary += String.fromCharCode(byte);
  return btoa(binary).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/g, '');
}

async function fixture() {
  const pair = await globalThis.crypto.subtle.generateKey(
    { name: 'ECDSA', namedCurve: 'P-256' },
    true,
    ['sign', 'verify']
  );
  const spki = new Uint8Array(await globalThis.crypto.subtle.exportKey('spki', pair.publicKey));
  const verifier = await P256NativeAttestationVerifier.fromSpki(spki, {
    maxAgeMs: 2_000,
    maxFutureSkewMs: 100,
  });
  const context: NativeAttestationContext = {
    backendId: 'wireguard-plugin',
    protocolId: 'WIREGUARD',
    protocolTransport: 'UDP',
    sessionId: 'session-123456',
    sessionEpoch: 4,
    networkGeneration: 7,
    challengeNonce: createNativeAttestationNonce(),
    peerFingerprintSha256: 'a'.repeat(64),
    evidenceType: 'WIREGUARD_NOISE_IK',
  };
  const payload: NativeAttestationPayload = {
    schemaVersion: 1,
    ...context,
    observedAtEpochMillis: 10_000,
  };
  const signature = new Uint8Array(await globalThis.crypto.subtle.sign(
    { name: 'ECDSA', hash: 'SHA-256' },
    pair.privateKey,
    asArrayBuffer(serializeNativeAttestationPayload(payload))
  ));
  const evidence: NativeAttestationEvidence = {
    keyId: verifier.keyId,
    signatureBase64Url: base64Url(signature),
    payload,
  };
  return { verifier, context, payload, evidence };
}

test('P-256 native attestation: accepts correctly signed matching evidence', async () => {
  const { verifier, context, evidence } = await fixture();
  const result = await verifier.verify(evidence, context, 10_500);
  assert.equal(result.ok, true);
});

test('P-256 native attestation: consumes each valid nonce exactly once', async () => {
  const { verifier, context, evidence } = await fixture();
  const first = await verifier.verify(evidence, context, 10_500);
  assert.equal(first.ok, true);

  const replay = await verifier.verify(evidence, context, 10_500);
  assert.equal(replay.ok, false);
  if (!replay.ok) assert.equal(replay.error.code, CoreErrorCode.HANDSHAKE_UNVERIFIED);
});

test('P-256 native attestation: concurrent replay permits at most one success', async () => {
  const { verifier, context, evidence } = await fixture();
  const results = await Promise.all([
    verifier.verify(evidence, context, 10_500),
    verifier.verify(evidence, context, 10_500),
  ]);
  assert.equal(results.filter((result) => result.ok).length, 1);
});

test('P-256 native attestation: rejects altered context and replayed challenge', async () => {
  const { verifier, context, evidence } = await fixture();
  const wrongBackend = await verifier.verify(
    evidence,
    { ...context, backendId: 'other-backend' },
    10_500
  );
  assert.equal(wrongBackend.ok, false);
  if (!wrongBackend.ok) assert.equal(wrongBackend.error.code, CoreErrorCode.HANDSHAKE_UNVERIFIED);

  const wrongNonce = await verifier.verify(
    evidence,
    { ...context, challengeNonce: createNativeAttestationNonce() },
    10_500
  );
  assert.equal(wrongNonce.ok, false);
});

test('P-256 native attestation: rejects stale, future, and tampered signatures', async () => {
  const { verifier, context, evidence, payload } = await fixture();

  const stale = await verifier.verify(evidence, context, 20_001);
  assert.equal(stale.ok, false);

  const futureEvidence: NativeAttestationEvidence = {
    ...evidence,
    payload: { ...payload, observedAtEpochMillis: 20_000 },
  };
  const future = await verifier.verify(futureEvidence, context, 10_500);
  assert.equal(future.ok, false);

  const normalizedSignature = evidence.signatureBase64Url.replace(/-/g, '+').replace(/_/g, '/');
  const paddedSignature = normalizedSignature + '='.repeat((4 - (normalizedSignature.length % 4)) % 4);
  const signatureBytes = Uint8Array.from(atob(paddedSignature), c => c.charCodeAt(0));
  signatureBytes[0] ^= 0x01;
  const tampered: NativeAttestationEvidence = {
    ...evidence,
    signatureBase64Url: base64Url(signatureBytes),
  };
  const invalidSignature = await verifier.verify(tampered, context, 10_500);
  assert.equal(invalidSignature.ok, false);
});

test('P-256 native attestation: rejects evidence subtype from another protocol', async () => {
  const { verifier, context, evidence } = await fixture();
  const mismatchedContext: NativeAttestationContext = {
    ...context,
    protocolId: 'OPENVPN',
    protocolTransport: 'TCP',
    evidenceType: 'WIREGUARD_NOISE_IK',
  };
  const result = await verifier.verify(evidence, mismatchedContext, 10_500);
  assert.equal(result.ok, false);
  if (!result.ok) assert.equal(result.error.code, CoreErrorCode.HANDSHAKE_UNVERIFIED);
});

test('P-256 native attestation: rejects a different signing key ID', async () => {
  const { verifier, context, evidence } = await fixture();
  const result = await verifier.verify(
    { ...evidence, keyId: '0'.repeat(64) },
    context,
    10_500
  );
  assert.equal(result.ok, false);
});

test('P-256 native attestation: rejects freshness policy arithmetic overflow', async () => {
  const pair = await globalThis.crypto.subtle.generateKey(
    { name: 'ECDSA', namedCurve: 'P-256' },
    true,
    ['sign', 'verify']
  );
  const spki = new Uint8Array(await globalThis.crypto.subtle.exportKey('spki', pair.publicKey));
  await assert.rejects(
    () => P256NativeAttestationVerifier.fromSpki(spki, {
      maxAgeMs: Number.MAX_SAFE_INTEGER,
      maxFutureSkewMs: 1,
    }),
    /freshness policy is invalid/
  );
});

test('P-256 native attestation: rejects malformed payloads without throwing', async () => {
  const { verifier, context, evidence } = await fixture();
  const malformed = {
    ...evidence,
    payload: { ...evidence.payload, peerFingerprintSha256: 'not-a-fingerprint' },
  } as unknown as NativeAttestationEvidence;
  const result = await verifier.verify(malformed, context, 10_500);
  assert.equal(result.ok, false);
  if (!result.ok) assert.equal(result.error.code, CoreErrorCode.HANDSHAKE_UNVERIFIED);

  const invalidSession = {
    ...evidence,
    payload: { ...evidence.payload, sessionId: 'session\\u0000bad' },
  } as unknown as NativeAttestationEvidence;
  const invalidSessionResult = await verifier.verify(invalidSession, context, 10_500);
  assert.equal(invalidSessionResult.ok, false);
});
