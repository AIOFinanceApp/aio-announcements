'use strict';
const MAX_BYTES = 8192;
const DAY = 86400000;
const DURATIONS = Object.freeze([1, 3, 7, 14]);
const ID = /^[a-f0-9]{32}$/;
const KEY_ID = /^[a-z0-9-]{1,32}$/;
const PUBLIC_KEY = /^[a-f0-9]{64}$/;
const SIGNATURE = /^[a-f0-9]{128}$/;

function fields(value, keys) {
  return !!value && typeof value === 'object' && !Array.isArray(value) &&
    Object.keys(value).length === keys.length && keys.every(key => Object.hasOwn(value, key));
}

function plainText(value, limit, multiline = false) {
  if (typeof value !== 'string' || value.length > limit * 2 || !value.trim() ||
      value !== value.trim() || value !== value.normalize('NFC') || Array.from(value).length > limit) return false;
  const text = multiline ? value.replace(/\n/g, '') : value;
  return !/[\p{Cc}\p{Cs}\u061c\u200e\u200f\u2028-\u202e\u2066-\u2069\ufeff]/u.test(text);
}

function decodeManifest(payload, stream, now) {
  const manifest = JSON.parse(payload);
  if (!fields(manifest, ['version', 'stream', 'sequence', 'issuedAt', 'announcement']) ||
      manifest.version !== 1 || typeof manifest.stream !== 'string' || !ID.test(manifest.stream) || manifest.stream !== stream ||
      !Number.isSafeInteger(manifest.sequence) || manifest.sequence < 1 ||
      !Number.isSafeInteger(manifest.issuedAt) || manifest.issuedAt < 0 || manifest.issuedAt > now + 120000) return null;
  const post = manifest.announcement;
  if (post !== null && (!fields(post, ['id', 'type', 'title', 'message', 'publishedAt', 'expiresAt']) ||
      typeof post.id !== 'string' || !ID.test(post.id) || !['standard', 'important'].includes(post.type) ||
      !plainText(post.title, 80) || !plainText(post.message, 500, true) ||
      !Number.isSafeInteger(post.publishedAt) || post.publishedAt < 0 || post.publishedAt > manifest.issuedAt ||
      !Number.isSafeInteger(post.expiresAt) || !DURATIONS.includes((post.expiresAt - post.publishedAt) / DAY))) return null;
  return JSON.stringify(manifest) === payload ? manifest : null;
}

async function verifyEnvelope(raw, trust, now, verify) {
  try {
    if (typeof raw !== 'string' || raw.length > MAX_BYTES) return null;
    const envelope = JSON.parse(raw);
    if (!fields(envelope, ['keyId', 'payload', 'signature']) || typeof envelope.keyId !== 'string' ||
        !KEY_ID.test(envelope.keyId) || !Object.hasOwn(trust.publicKeys, envelope.keyId) ||
        typeof envelope.payload !== 'string' || typeof envelope.signature !== 'string' ||
        !SIGNATURE.test(envelope.signature)) return null;
    const key = trust.publicKeys[envelope.keyId];
    if (!PUBLIC_KEY.test(key) || !await verify(envelope.signature, envelope.payload, key)) return null;
    const manifest = decodeManifest(envelope.payload, trust.stream, now);
    return manifest && { manifest, signature: envelope.signature, keyId: envelope.keyId };
  } catch {
    return null;
  }
}

module.exports = { MAX_BYTES, DAY, DURATIONS, ID, PUBLIC_KEY, KEY_ID, plainText, decodeManifest, verifyEnvelope };
