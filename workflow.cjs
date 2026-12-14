'use strict';

const fs = require('node:fs/promises');
const os = require('node:os');
const path = require('node:path');
const { execFileSync } = require('node:child_process');
const protocol = require('./developerAnnouncementProtocol.cjs');
const { createPublisher, PublicationError } = require('./publisher.cjs');
const trust = require('./developerAnnouncementTrust.json');
const publisher = createPublisher(protocol);
const env = process.env;
const stateRef = 'announcement-state';
const journalPath = 'publication-' + trust.stream + '.json';
const artifactName = 'announcement-preview';

function assertTrust() {
  if (!protocol.ID.test(trust.stream) || trust.url !== 'https://aiofinanceapp.github.io/aio-announcements/feed.json' ||
      Object.keys(trust.publicKeys).length < 2 ||
      !Object.entries(trust.publicKeys).every(([id, key]) => protocol.KEY_ID.test(id) && protocol.PUBLIC_KEY.test(key)) ||
      new Set(Object.values(trust.publicKeys)).size !== Object.keys(trust.publicKeys).length) {
    throw new PublicationError('Configure the same stream, primary and recovery public keys in the app and publisher.');
  }
}

async function api(route, options = {}) {
  return fetch('https://api.github.com/repos/' + env.GITHUB_REPOSITORY + route, {
    ...options, redirect: 'manual', signal: AbortSignal.timeout(15000),
    headers: { Authorization: 'Bearer ' + env.GH_TOKEN, Accept: 'application/vnd.github+json',
      'X-GitHub-Api-Version': '2022-11-28', ...(options.body ? { 'Content-Type': 'application/json' } : {}) },
  });
}

async function readBody(response, max) {
  if (Number(response.headers.get('content-length')) > max || !response.body) throw new PublicationError('Response too large or unavailable.');
  const parts = [];
  let size = 0;
  for await (const chunk of response.body) {
    size += chunk.length;
    if (size > max) throw new PublicationError('Response exceeds limit.');
    parts.push(chunk);
  }
  return Buffer.concat(parts, size);
}

async function json(response, why) {
  if (!response.ok) throw new PublicationError(why + ' (HTTP ' + response.status + ').');
  return JSON.parse(await readBody(response, 131072));
}

async function loadJournal() {
  const endpoint = '/contents/' + journalPath;
  const response = await api(endpoint + '?ref=' + stateRef);
  if (response.status === 404) {
    await json(await api('/git/ref/heads/' + stateRef), 'Create the announcement-state branch first');
    return { endpoint };
  }
  const metadata = await json(response, 'Cannot read signing journal');
  const record = JSON.parse(Buffer.from(metadata.content, 'base64').toString('utf8'));
  const signed = await publisher.verifySigned(record.raw, trust, Date.now());
  if (!signed || !/^\d+$/.test(record.previewRun) || !/^[a-f0-9]{64}$/.test(record.previewDigest)) {
    throw new PublicationError('The signing journal failed validation. Resolve it before publishing.');
  }
  return { endpoint, record, manifest: signed.manifest, sha: metadata.sha };
}

async function liveFeed() {
  const response = await fetch(trust.url, { redirect: 'error', cache: 'no-cache', signal: AbortSignal.timeout(5000) });
  if (response.status !== 200 || response.url !== trust.url ||
      !/^application\/json(?:\s*;|$)/i.test(response.headers.get('content-type') || '')) return null;
  return (await readBody(response, protocol.MAX_BYTES)).toString('utf8');
}

async function summary(text) {
  await fs.appendFile(env.GITHUB_STEP_SUMMARY, text + '\n');
}

async function runPreview() {
  const journal = await loadJournal();
  const review = publisher.preview({
    operation: env.OPERATION, target: env.TARGET, type: env.TYPE, title: env.TITLE,
    message: env.MESSAGE, duration: env.DURATION,
  }, journal.manifest);
  const prepared = { run: env.GITHUB_RUN_ID, head: env.GITHUB_SHA, stream: trust.stream, review };
  await fs.writeFile('preview.json', JSON.stringify(prepared), { flag: 'wx' });
  await summary(publisher.previewSummary(review, env.GITHUB_RUN_ID));
}

async function previewArtifact(run) {
  const base = '/actions/runs/' + run;
  const info = await json(await api(base), 'Preview run unavailable');
  if (info.event !== 'workflow_dispatch' || info.conclusion !== 'success' ||
      info.head_branch !== 'main' || info.head_sha !== env.GITHUB_SHA ||
      String(info.actor?.id) !== env.OWNER_ID || String(info.triggering_actor?.id) !== env.OWNER_ID ||
      info.path !== '.github/workflows/preview-announcement.yml' ||
      info.repository?.full_name?.toLowerCase() !== env.GITHUB_REPOSITORY.toLowerCase() ||
      info.head_repository?.full_name?.toLowerCase() !== env.GITHUB_REPOSITORY.toLowerCase()) {
    throw new PublicationError('Use a successful owner preview from the current main branch.');
  }
  const { artifacts } = await json(await api(base + '/artifacts?name=' + artifactName), 'Cannot read preview artifact');
  if (artifacts?.length !== 1) throw new PublicationError('Preview artifact unavailable.');
  const artifact = artifacts[0];
  if (artifact.name !== artifactName || artifact.expired || artifact.size_in_bytes > 16384 ||
      !/^sha256:[a-f0-9]{64}$/.test(artifact.digest) || !Number.isSafeInteger(artifact.id)) throw new PublicationError('Invalid preview artifact.');
  const redirect = await api('/actions/artifacts/' + artifact.id + '/zip');
  if (redirect.status !== 302) throw new PublicationError('Artifact download unavailable.');
  const location = new URL(redirect.headers.get('location'));
  if (location.protocol !== 'https:' || location.username || location.password ||
      !/(?:^|\.)(?:blob\.core\.windows\.net|githubusercontent\.com)$/.test(location.hostname)) throw new PublicationError('Unexpected artifact host.');
  const archive = await fetch(location, { redirect: 'error', signal: AbortSignal.timeout(10000) });
  if (!archive.ok) throw new PublicationError('Preview artifact unavailable.');
  const bytes = await readBody(archive, 16384);
  if ('sha256:' + publisher.hash(bytes) !== artifact.digest) throw new PublicationError('Artifact digest mismatch.');
  const folder = await fs.mkdtemp(path.join(os.tmpdir(), 'aio-preview-'));
  try {
    const zip = path.join(folder, 'preview.zip');
    await fs.writeFile(zip, bytes);
    const body = execFileSync('unzip', ['-p', zip, 'preview.json'], { maxBuffer: 8192, timeout: 5000 });
    const result = JSON.parse(body);
    if (result.run !== run || result.head !== env.GITHUB_SHA || result.stream !== trust.stream) throw new PublicationError('Preview identity mismatch.');
    return { review: result.review, digest: publisher.hash(body) };
  } finally {
    await fs.rm(folder, { recursive: true, force: true });
  }
}

async function preparePublication() {
  const run = env.PREVIEW_RUN?.trim();
  if (!/^\d{1,20}$/.test(run || '') || env.CONFIRM !== 'true') throw new PublicationError('Enter the reviewed preview number and confirm.');
  const journal = await loadJournal();
  let raw = journal.record?.raw;
  let manifest = journal.manifest;
  if (journal.record?.previewRun !== run) {
    if (raw && await liveFeed() !== raw) throw new PublicationError('A previous publication is pending. Retry preview ' + journal.record.previewRun + ' first.');
    const { review, digest } = await previewArtifact(run);
    manifest = publisher.materialize(review, journal.manifest, trust);
    raw = publisher.signManifest(manifest, trust, env.SIGNING_KEY_ID, env.SIGNING_KEY);
    const record = { raw, previewRun: run, previewDigest: digest };
    await json(await api(journal.endpoint, {
      method: 'PUT',
      body: JSON.stringify({ message: 'Record announcement state ' + manifest.sequence, branch: stateRef,
        ...(journal.sha ? { sha: journal.sha } : {}), content: Buffer.from(JSON.stringify(record)).toString('base64') }),
    }), 'Could not commit the announcement state. Retry the same preview');
  }
  await fs.mkdir('public-feed', { recursive: true });
  await fs.writeFile('public-feed/feed.json', raw);
  await fs.appendFile(env.GITHUB_OUTPUT, 'digest=' + publisher.hash(raw) + '\nsequence=' + manifest.sequence + '\n');
  await summary('Signed state ready for Pages. If deployment or verification fails, retry preview **' + run + '**.');
}

async function verifyPublication() {
  if (!/^[a-f0-9]{64}$/.test(env.EXPECTED_DIGEST || '')) throw new PublicationError('Missing expected feed digest.');
  for (let attempt = 0; attempt < 8; attempt += 1) {
    const raw = await liveFeed().catch(() => null);
    const signed = raw && await publisher.verifySigned(raw, trust, Date.now());
    if (signed && publisher.hash(raw) === env.EXPECTED_DIGEST) {
      const post = signed.manifest.announcement;
      const format = value => new Intl.DateTimeFormat('en-US', { dateStyle: 'medium', timeStyle: 'short', timeZone: 'America/Chicago' }).format(value);
      await summary(post
        ? '# Published and verified\n\nAnnouncement ID: `' + post.id + '`\n\nType: ' + post.type +
          '\n\nPublished: ' + format(post.publishedAt) + ' Central\n\nExpires: ' + format(post.expiresAt) + ' Central'
        : '# Published and verified\n\nThe public feed contains no active announcement.');
      return;
    }
    await new Promise(resolve => setTimeout(resolve, 5000));
  }
  throw new PublicationError('Public feed verification pending. Retry the same preview.');
}

(async () => {
  publisher.requireOwner(env);
  assertTrust();
  const command = { preview: runPreview, publish: preparePublication, verify: verifyPublication, authorize: async () => {} }[process.argv[2]];
  if (!command) throw new PublicationError('Unknown publishing operation.');
  await command();
})().catch(error => {
  // Never print request URLs, response bodies, credentials or exception stacks in public logs.
  const message = error instanceof PublicationError ? error.message : 'The announcement workflow failed. Check configuration and retry safely.';
  console.error(message.replace(/[\r\n]/g, ' ').slice(0, 220));
  process.exitCode = 1;
});
