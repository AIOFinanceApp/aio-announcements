'use strict';
const { createHash, createPrivateKey, createPublicKey, randomBytes, sign, verify } = require('node:crypto');

class PublicationError extends Error {}

function createPublisher(protocol) {
  const { DAY, DURATIONS, ID, KEY_ID, MAX_BYTES, plainText, decodeManifest } = protocol;
  const hash = bytes => createHash('sha256').update(bytes).digest('hex');
  const verificationKey = hex => createPublicKey({
    key: Buffer.concat([Buffer.from('302a300506032b6570032100', 'hex'), Buffer.from(hex, 'hex')]),
    format: 'der', type: 'spki',
  });
  const verifySigned = (raw, trust, now) => protocol.verifyEnvelope(raw, trust, now,
    (signature, payload, key) => verify(null, Buffer.from(payload), verificationKey(key), Buffer.from(signature, 'hex')));

  function preview(input, manifest, time = Date.now()) {
    const operation = input.operation;
    if (!['create', 'correct', 'withdraw', 'initialize'].includes(operation)) throw new PublicationError('Choose a valid operation.');
    const sequence = manifest?.sequence || 0;
    const current = manifest?.announcement;
    const active = current?.expiresAt > time ? current : null;
    if (operation === 'initialize' && sequence) throw new PublicationError('The feed is already initialized.');
    if (operation === 'create' && !sequence) throw new PublicationError('Initialize the feed before posting.');
    if (operation === 'correct' || operation === 'withdraw') {
      if (!active || input.target !== active.id) throw new PublicationError('Use the full ID of the current, unexpired announcement.');
    }
    const title = input.title?.trim().normalize('NFC') || '';
    const message = input.message?.replace(/\r\n/g, '\n').trim().normalize('NFC') || '';
    const duration = Number(input.duration);
    if (operation === 'create' && (!['standard', 'important'].includes(input.type) || !DURATIONS.includes(duration))) {
      throw new PublicationError('Choose a valid announcement type and duration.');
    }
    if (['create', 'correct'].includes(operation) && (!plainText(title, 80) || !plainText(message, 500, true))) {
      throw new PublicationError('Enter a valid plain-text title (80 characters) and message (500 characters).');
    }
    const changesText = operation === 'create' || operation === 'correct';
    return {
      operation,
      title: changesText ? title : '',
      message: changesText ? message : '',
      type: operation === 'create' ? input.type : active?.type || '',
      duration: operation === 'create' ? duration : active ? (active.expiresAt - active.publishedAt) / DAY : 0,
      target: active?.id || '',
      replacesTitle: active?.title || '',
      expectedSequence: sequence,
      preparedAt: time,
    };
  }

  function materialize(reviewed, current, trust, time = Date.now(), newId = () => randomBytes(16).toString('hex')) {
    if (!Number.isSafeInteger(reviewed.preparedAt) || time < reviewed.preparedAt || time - reviewed.preparedAt > DAY) {
      throw new PublicationError('The preview expired. Run Preview Announcement again.');
    }
    const rebuilt = preview(reviewed, current, time);
    if (JSON.stringify({ ...rebuilt, preparedAt: reviewed.preparedAt }) !== JSON.stringify(reviewed)) {
      throw new PublicationError('The current announcement changed. Run Preview Announcement again.');
    }
    let announcement = null;
    if (rebuilt.operation === 'create') {
      announcement = { id: newId(), type: rebuilt.type, title: rebuilt.title, message: rebuilt.message,
        publishedAt: time, expiresAt: time + rebuilt.duration * DAY };
    } else if (rebuilt.operation === 'correct') {
      announcement = { ...current.announcement, title: rebuilt.title, message: rebuilt.message };
    }
    const manifest = { version: 1, stream: trust.stream, sequence: rebuilt.expectedSequence + 1, issuedAt: time, announcement };
    if (!ID.test(trust.stream) || !decodeManifest(JSON.stringify(manifest), trust.stream, time)) throw new PublicationError('Invalid publication.');
    return manifest;
  }

  function signManifest(manifest, trust, keyId, secret) {
    if (!KEY_ID.test(keyId) || !Object.hasOwn(trust.publicKeys, keyId) || !secret) throw new PublicationError('Signing is not configured.');
    const key = createPrivateKey({ key: Buffer.from(secret, 'base64'), format: 'der', type: 'pkcs8' });
    if (key.asymmetricKeyType !== 'ed25519' || !createPublicKey(key).export({ format: 'der', type: 'spki' }).equals(
      verificationKey(trust.publicKeys[keyId]).export({ format: 'der', type: 'spki' }))) {
      throw new PublicationError('The signing key does not match the trusted public key.');
    }
    const payload = JSON.stringify(manifest);
    const raw = JSON.stringify({ keyId, payload, signature: sign(null, Buffer.from(payload), key).toString('hex') });
    if (Buffer.byteLength(raw) > MAX_BYTES) throw new PublicationError('Publication exceeds size limit.');
    return raw;
  }

  function requireOwner(env) {
    if (!/^\d+$/.test(env.OWNER_ID || '') || !env.OWNER_LOGIN ||
      !/^aiofinanceapp\/aio-announcements$/i.test(env.GITHUB_REPOSITORY || '') ||
      env.GITHUB_EVENT_NAME !== 'workflow_dispatch' || env.GITHUB_REF !== 'refs/heads/main' ||
      env.GITHUB_ACTOR_ID !== env.OWNER_ID || env.GITHUB_ACTOR?.toLowerCase() !== env.OWNER_LOGIN.toLowerCase() ||
      env.GITHUB_TRIGGERING_ACTOR?.toLowerCase() !== env.OWNER_LOGIN.toLowerCase()) {
      throw new PublicationError('Only the configured owner can run this workflow from main in the announcement repository.');
    }
  }

  function previewSummary(review, run) {
    const escape = text => text.replace(/[&<>]/g, char => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;' }[char]));
    const hasMessage = ['create', 'correct'].includes(review.operation);
    const type = review.type === 'important' ? 'Important Announcement' : 'Standard Announcement';
    return [
      '# Announcement preview ' + run,
      'Operation: **' + review.operation + '**',
      review.target ? 'Current announcement ID: `' + review.target + '`\n<pre>' + escape(review.replacesTitle) + '</pre>' : 'There is no active message to replace.',
      hasMessage ? (review.type === 'important' ? 'Placement: one-time Home dialog with centered Done, and the What’s New pin.' : 'Placement: What’s New pin only.') : 'Result: no pinned announcement.',
      hasMessage ? 'Type: ' + type + ' / ' + review.duration + ' days' + (review.operation === 'correct' ? ' from the original publication. The original expiration and appearance record stay in effect.' : ' from publication.') : '',
      hasMessage ? '<pre>' + escape(review.title) + '\n\n' + escape(review.message) + '</pre>' : '',
      'Review this exact content, then open **Publish Announcement** and enter **' + run + '**. This preview expires after 24 hours.',
    ].filter(Boolean).join('\n\n') + '\n';
  }

  return { hash, preview, materialize, signManifest, verifySigned, requireOwner, previewSummary };
}

module.exports = { createPublisher, PublicationError };
