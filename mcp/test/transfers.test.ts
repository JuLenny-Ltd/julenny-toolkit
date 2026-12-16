// Background transfers: dedupe, repeat calls, the wait window, download checks, and what
// transfer_status may return. Run with: npm test (in mcp/).
import { test, after } from 'node:test';
import assert from 'node:assert/strict';
import { createServer, type Server } from 'node:http';
import { createHash } from 'node:crypto';
import { mkdtempSync, writeFileSync, existsSync, readFileSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import type { AddressInfo } from 'node:net';
import {
  TransferRegistry, transfers, replyForTransfer, downloadToFile, TransferIntegrityError,
  setTransferWaitMs, TRANSFER_WAIT_MS,
} from '../src/tools/lib/transfers.js';
import { registerPipelineTools } from '../src/tools/pipeline.js';

// Every verb resolves its files in this folder.
const workdir = mkdtempSync(join(tmpdir(), 'jl-transfers-'));
process.env.JULENNY_WORKDIR = workdir;
after(() => rmSync(workdir, { recursive: true, force: true }));

const sha = (b: Buffer) => createHash('sha256').update(b).digest('hex');
const deferred = () => {
  let resolve!: () => void;
  const promise = new Promise<void>((r) => { resolve = r; });
  return { promise, resolve };
};
const meta = (over: Record<string, unknown> = {}) => ({
  kind: 'upload' as const, verb: 'publish_keysetup_message', permissionId: 'perm-1',
  messageType: 'sum-round1', path: join(workdir, 'share.bin'), bytesTotal: 100, ...over,
});
const textOf = (r: { content: Array<{ text: string }> }) => JSON.parse(r.content[0].text) as Record<string, unknown>;

// A local object store: serves `body` (after `delayMs`), and counts requests.
async function serve(body: Buffer, delayMs = 0): Promise<{ url: string; hits: () => number; server: Server }> {
  let hits = 0;
  const server = createServer((_req, res) => {
    hits++;
    setTimeout(() => {
      res.writeHead(200, { 'Content-Type': 'application/octet-stream', 'Content-Length': String(body.length) });
      res.end(body);
    }, delayMs);
  });
  await new Promise<void>((r) => server.listen(0, '127.0.0.1', r));
  const { port } = server.address() as AddressInfo;
  after(() => server.close());
  return { url: `http://127.0.0.1:${port}/object`, hits: () => hits, server };
}

test('the wait window is a short fixed constant', () => {
  assert.equal(TRANSFER_WAIT_MS, 20_000);
});

test('a repeat call while a transfer runs joins it instead of starting another', async () => {
  const reg = new TransferRegistry();
  const gate = deferred();
  let runs = 0;
  const run = async () => { runs++; await gate.promise; return { objectKey: 'k1' }; };
  const a = reg.startOrJoin('publish:perm-1:5:sum-round1', meta(), run);
  const b = reg.startOrJoin('publish:perm-1:5:sum-round1', meta(), run);
  assert.equal(a.joined, false);
  assert.equal(b.joined, true);
  assert.equal(b.transfer.id, a.transfer.id);
  assert.equal(runs, 1);
  gate.resolve();
  await a.transfer.settled;
  assert.equal(a.transfer.state, 'done');
});

// The platform may have lost or reset a message since (a keysetup restart): answering a new
// call from the finished transfer would report success without registering anything.
test('a finished transfer is never the answer to a new call: the work runs again', async () => {
  const reg = new TransferRegistry();
  let runs = 0;
  const run = async () => { runs++; return { objectKey: `k${runs}` }; };
  const first = reg.startOrJoin('key', meta(), run);
  await first.transfer.settled;
  const again = reg.startOrJoin('key', meta(), run);
  assert.equal(again.joined, false);
  assert.notEqual(again.transfer.id, first.transfer.id);
  await again.transfer.settled;
  assert.deepEqual(again.transfer.result, { objectKey: 'k2' });
  assert.equal(runs, 2);
});

test('a failure stops being listed once the same message succeeds under another key, or once it is old', async () => {
  const reg = new TransferRegistry();
  const failedDl = reg.startOrJoin('download:perm-r:relin-round2:a.bin',
    meta({ kind: 'download', permissionId: 'perm-r', messageType: 'relin-round2' }),
    async () => { throw new Error('download failed with HTTP 503'); });
  const failedOther = reg.startOrJoin('download:perm-r:sum-round1:c.bin',
    meta({ kind: 'download', permissionId: 'perm-r', messageType: 'sum-round1' }),
    async () => { throw new Error('download failed with HTTP 503'); });
  await Promise.all([failedDl.transfer.settled, failedOther.transfer.settled]);
  assert.equal(reg.list({ states: ['failed'] }).length, 2);

  // The same message, retried under another output name, succeeds: its failure is moot.
  const retried = reg.startOrJoin('download:perm-r:relin-round2:b.bin',
    meta({ kind: 'download', permissionId: 'perm-r', messageType: 'relin-round2' }), async () => ({}));
  await retried.transfer.settled;
  assert.deepEqual(reg.list({ states: ['failed'] }).map((t) => t.id), [failedOther.transfer.id]);
  // transfer_status by id still knows it.
  assert.equal(reg.get(failedDl.transfer.id)?.state, 'failed');

  // An old failure is left out when asked.
  failedOther.transfer.finishedAt = Date.now() - 60 * 60_000;
  assert.equal(reg.list({ states: ['failed'], failedWithinMs: 30 * 60_000 }).length, 0);
  assert.equal(reg.list({ states: ['failed'] }).length, 1);
});

test('a failed transfer is restarted by the next call', async () => {
  const reg = new TransferRegistry();
  let runs = 0;
  const first = reg.startOrJoin('key', meta(), async () => { runs++; throw new Error('HTTP 503'); });
  await first.transfer.settled;
  assert.equal(first.transfer.state, 'failed');
  assert.equal(first.transfer.error, 'HTTP 503');
  const second = reg.startOrJoin('key', meta(), async () => { runs++; return { ok: 1 }; });
  assert.equal(second.joined, false);
  await second.transfer.settled;
  assert.equal(second.transfer.state, 'done');
  assert.equal(runs, 2);
  // Only the latest transfer under a key is listed.
  assert.deepEqual(reg.list().map((t) => t.id), [second.transfer.id]);
});

test('inside the window the verb answers as before; past it, with a transferId, and the work completes in the background', async () => {
  const reg = new TransferRegistry();
  const quick = reg.startOrJoin('quick', meta(), async () => ({ objectKey: 'k', mode: 'objectStorage' }));
  assert.deepEqual(textOf(await replyForTransfer(quick.transfer, undefined, 1_000)), { ok: true, objectKey: 'k', mode: 'objectStorage' });

  const failing = reg.startOrJoin('failing', meta(), async () => { throw new Error('wrap-envelope (reference) failed: bad key'); });
  const failed = await replyForTransfer(failing.transfer, undefined, 1_000);
  assert.equal(failed.isError, true);
  assert.equal(textOf(failed).error, 'wrap-envelope (reference) failed: bad key');

  const gate = deferred();
  const slow = reg.startOrJoin('slow', meta(), async (ctl) => {
    ctl.progress(40);
    await gate.promise;
    return { objectKey: 'k2' };
  });
  const r = textOf(await replyForTransfer(slow.transfer, undefined, 30));
  assert.equal(r.ok, true);
  assert.equal(r.transferId, slow.transfer.id);
  assert.equal(r.state, 'running');
  assert.equal(r.bytesDone, 40);
  assert.equal(r.bytesTotal, 100);
  assert.match(String(r.summary), /transfer_status/);
  assert.match(String(r.summary), /Do not call publish_keysetup_message again/);
  assert.equal(r.objectKey, undefined);

  gate.resolve();
  await slow.transfer.settled;
  assert.equal(slow.transfer.state, 'done');
  assert.equal(slow.transfer.bytesDone, 100);
  assert.deepEqual(slow.transfer.result, { objectKey: 'k2' });
});

test('progress notifications are sent only with a progress token, and only as the count grows', async () => {
  const reg = new TransferRegistry();
  const gate = deferred();
  const t = reg.startOrJoin('p', meta(), async (ctl) => { ctl.progress(10); await gate.promise; return {}; }).transfer;
  const sent: unknown[] = [];
  const sink = { _meta: { progressToken: 'tok' }, sendNotification: async (n: unknown) => { sent.push(n); } };
  // No token: nothing is sent.
  await replyForTransfer(t, { sendNotification: sink.sendNotification }, 50);
  assert.equal(sent.length, 0);
  await replyForTransfer(t, sink, 4_300);
  gate.resolve();
  await t.settled;
  // The count did not grow after the first notification, so only one went out.
  assert.deepEqual(sent, [{ method: 'notifications/progress', params: { progressToken: 'tok', progress: 10, total: 100 } }]);
});

test('a download is streamed, checked and renamed into place', async () => {
  const body = Buffer.from('ciphertext share '.repeat(5000));
  const store = await serve(body);
  const out = join(workdir, 'peer-share-ok.bin');
  let seen = 0;
  const r = await downloadToFile({
    url: store.url, out, expectedSha256: sha(body), expectedSize: body.length, onProgress: (n) => { seen = n; },
  });
  assert.equal(r.alreadyPresent, false);
  assert.equal(r.bytes, body.length);
  assert.equal(r.sha256, sha(body));
  assert.equal(seen, body.length);
  assert.ok(readFileSync(out).equals(body));
  assert.equal(existsSync(`${out}.part`), false);
});

test('a download whose sha256 does not match is deleted and fails', async () => {
  const body = Buffer.from('the wrong bytes');
  const store = await serve(body);
  const out = join(workdir, 'peer-share-badsha.bin');
  await assert.rejects(
    downloadToFile({ url: store.url, out, expectedSha256: sha(Buffer.from('the right bytes')), expectedSize: body.length }),
    (e: unknown) => e instanceof TransferIntegrityError && /checksum/.test((e as Error).message),
  );
  assert.equal(existsSync(out), false);
  assert.equal(existsSync(`${out}.part`), false);
});

test('a download of the wrong size is deleted and fails, also when no sha256 was given', async () => {
  const body = Buffer.from('short');
  const store = await serve(body);
  const out = join(workdir, 'peer-share-badsize.bin');
  await assert.rejects(
    downloadToFile({ url: store.url, out, expectedSize: body.length + 10 }),
    (e: unknown) => e instanceof TransferIntegrityError && /bytes/.test((e as Error).message),
  );
  assert.equal(existsSync(out), false);
  assert.equal(existsSync(`${out}.part`), false);
});

test('a file already present with the expected sha256 is not downloaded again', async () => {
  const body = Buffer.from('already here');
  const store = await serve(body);
  const out = join(workdir, 'peer-share-present.bin');
  writeFileSync(out, body);
  const r = await downloadToFile({ url: store.url, out, expectedSha256: sha(body), expectedSize: body.length });
  assert.equal(r.alreadyPresent, true);
  assert.equal(store.hits(), 0);
  // A same-sized file with other contents is replaced.
  writeFileSync(out, Buffer.from('already HERE'));
  const again = await downloadToFile({ url: store.url, out, expectedSha256: sha(body), expectedSize: body.length });
  assert.equal(again.alreadyPresent, false);
  assert.equal(store.hits(), 1);
  assert.ok(readFileSync(out).equals(body));
});

// The pipeline verbs, registered on a stand-in server with a stand-in platform.
type Handler = (args: Record<string, unknown>, extra?: unknown) => Promise<{ content: Array<{ text: string }>; isError?: boolean }>;
function registerWith(apiGet: (path: string) => Promise<unknown>) {
  const handlers = new Map<string, Handler>();
  const server = {
    tool: (name: string, _description: string, _schema: unknown, handler: Handler) => handlers.set(name, handler),
  };
  registerPipelineTools(server as never, { get: apiGet } as never);
  return handlers;
}

test('download_keysetup_message: past the window it returns a transferId, a repeat call joins, and the result arrives through transfer_status', async () => {
  const body = Buffer.from('a large peer share '.repeat(20000));
  const store = await serve(body, 300);
  const handlers = registerWith(async () => ({
    messages: [{
      messageType: 'sum-round1-continue', downloadUrl: store.url,
      payloadSha256Hex: sha(body), payloadSizeBytes: body.length,
      // Fields a verb must never pass on.
      senderCompanyId: 'company-x', objectKey: 'internal/key',
    }],
  }));
  setTransferWaitMs(30);
  try {
    const dl = handlers.get('download_keysetup_message')!;
    const args = { permissionId: 'perm-dl', messageType: 'sum-round1-continue', output: 'peer-sum.bin' };
    const first = textOf(await dl(args));
    assert.equal(first.state, 'running');
    const second = textOf(await dl(args));
    assert.equal(second.transferId, first.transferId);
    assert.equal(store.hits(), 1);

    setTransferWaitMs(5_000);
    const status = handlers.get('transfer_status')!;
    const done = textOf(await status({ transferId: first.transferId }));
    assert.equal(done.state, 'done');
    assert.equal(done.sha256, sha(body));
    assert.equal(done.percent, 100);
    assert.deepEqual(done.result, {
      output: join(workdir, 'peer-sum.bin'), mode: 'objectStorage', bytes: body.length, messageType: 'sum-round1-continue',
    });
    assert.ok(readFileSync(join(workdir, 'peer-sum.bin')).equals(body));

    // A later call answers from the file on disk without downloading it again.
    const third = textOf(await dl(args));
    assert.equal(third.ok, true);
    assert.equal(third.output, join(workdir, 'peer-sum.bin'));
    assert.equal(store.hits(), 1);
  } finally {
    setTransferWaitMs(TRANSFER_WAIT_MS);
  }
});

test('download_keysetup_message fails plainly when the payload does not match what the sender signed', async () => {
  const body = Buffer.from('tampered share');
  const store = await serve(body);
  const handlers = registerWith(async () => ({
    messages: [{ messageType: 'relin-round2', downloadUrl: store.url, payloadSha256Hex: 'ab'.repeat(32), payloadSizeBytes: body.length }],
  }));
  const r = await handlers.get('download_keysetup_message')!({ permissionId: 'perm-bad', messageType: 'relin-round2', output: 'peer-relin2.bin' });
  assert.equal(r.isError, true);
  assert.match(String(textOf(r).error), /checksum/);
  assert.equal(existsSync(join(workdir, 'peer-relin2.bin')), false);
});

// Without a signed digest the old dedupe took a finished download of the same size, to the
// same file name, for the answer: round 2 came back as round 1's bytes.
test('download_keysetup_message: two messages fetched to one file name are never taken for each other', async () => {
  const round1 = Buffer.alloc(4000, 0x31);
  const round2 = Buffer.alloc(4000, 0x32);
  const store1 = await serve(round1);
  const store2 = await serve(round2);
  const handlers = registerWith(async () => ({
    messages: [
      { messageType: 'relin-round1', downloadUrl: store1.url, payloadSizeBytes: round1.length },
      { messageType: 'relin-round2', downloadUrl: store2.url, payloadSizeBytes: round2.length },
    ],
  }));
  const dl = handlers.get('download_keysetup_message')!;
  const out = join(workdir, 'peer-relin-same.bin');
  const a = textOf(await dl({ permissionId: 'perm-same', messageType: 'relin-round1', output: 'peer-relin-same.bin' }));
  assert.equal(a.ok, true);
  assert.ok(readFileSync(out).equals(round1));
  const b = textOf(await dl({ permissionId: 'perm-same', messageType: 'relin-round2', output: 'peer-relin-same.bin' }));
  assert.equal(b.ok, true);
  assert.equal(b.messageType, 'relin-round2');
  assert.equal(store2.hits(), 1);
  assert.ok(readFileSync(out).equals(round2));
});

test('download_keysetup_message refuses a file another download is still writing', async () => {
  const slowBody = Buffer.alloc(4000, 0x41);
  const slow = await serve(slowBody, 400);
  const other = await serve(Buffer.alloc(4000, 0x42));
  const handlers = registerWith(async () => ({
    messages: [
      { messageType: 'sum-round1', downloadUrl: slow.url, payloadSizeBytes: slowBody.length },
      { messageType: 'sum-round1-continue', downloadUrl: other.url, payloadSizeBytes: 4000 },
    ],
  }));
  const dl = handlers.get('download_keysetup_message')!;
  setTransferWaitMs(30);
  try {
    const first = textOf(await dl({ permissionId: 'perm-busy', messageType: 'sum-round1', output: 'peer-busy.bin' }));
    assert.equal(first.state, 'running');
    const clash = await dl({ permissionId: 'perm-busy', messageType: 'sum-round1-continue', output: 'peer-busy.bin' });
    assert.equal(clash.isError, true);
    assert.match(String(textOf(clash).error), /still writing 'peer-busy\.bin'/);
    assert.equal(other.hits(), 0);
    await transfers.get(String(first.transferId))!.settled;
    assert.ok(readFileSync(join(workdir, 'peer-busy.bin')).equals(slowBody));
  } finally {
    setTransferWaitMs(TRANSFER_WAIT_MS);
  }
});

test('verify_keys compares checksums in any letter case and reports a matching key as ok', async () => {
  const key = Buffer.from('joint public key bytes');
  writeFileSync(join(workdir, 'vk-pk.bin'), key);
  const store = await serve(key);
  const handlers = registerWith(async (path: string) => (path.endsWith('/key-manifest')
    ? {
      keysetupState: 'complete',
      keys: { joint_public_key: { sha256Hex: sha(key).toUpperCase(), sizeBytes: key.length, verified: 'signed', downloadUrl: store.url } },
    }
    : {}));
  const r = textOf(await handlers.get('verify_keys')!({ permissionId: 'perm-vk', files: { joint_public_key: 'vk-pk.bin' } }));
  const results = r.results as Array<Record<string, unknown>>;
  assert.equal(results.length, 1);
  assert.equal(results[0].status, 'ok');
  assert.equal(store.hits(), 0);
});

const ALLOWED = new Set([
  'ok', 'transferId', 'verb', 'kind', 'messageType', 'keyType', 'state', 'bytesDone', 'bytesTotal', 'percent',
  'sha256', 'error', 'output', 'result', 'summary',
]);

test('transfer_status returns only allowlisted fields', async () => {
  const handlers = registerWith(async () => ({}));
  const status = handlers.get('transfer_status')!;
  const up = transfers.startOrJoin('allowlist-upload', meta({ permissionId: 'perm-allow' }), async (ctl) => {
    ctl.setSha256('cd'.repeat(32));
    return { objectKey: 'k', mode: 'objectStorage', messageType: 'sum-round1' };
  }).transfer;
  const failing = transfers.startOrJoin('allowlist-failed', meta({ permissionId: 'perm-allow', kind: 'download', path: join(workdir, 'x.bin') }), async () => {
    throw new Error('download failed with HTTP 403');
  }).transfer;
  await Promise.all([up.settled, failing.settled]);

  const one = textOf(await status({ transferId: up.id }));
  for (const k of Object.keys(one)) assert.ok(ALLOWED.has(k), `unexpected field ${k}`);
  // The local file being sent and the dedupe key are internal.
  assert.equal(one.output, undefined);
  assert.equal(JSON.stringify(one).includes('allowlist-upload'), false);
  assert.equal(one.sha256, 'cd'.repeat(32));

  const listed = textOf(await status({ permissionId: 'perm-allow' }));
  assert.deepEqual(Object.keys(listed).sort(), ['ok', 'summary', 'transfers']);
  const rows = listed.transfers as Array<Record<string, unknown>>;
  assert.equal(rows.length, 2);
  for (const row of rows) for (const k of Object.keys(row)) assert.ok(ALLOWED.has(k), `unexpected field ${k}`);
  const failedRow = rows.find((r) => r.state === 'failed')!;
  assert.equal(failedRow.error, 'download failed with HTTP 403');
  assert.equal(failedRow.output, join(workdir, 'x.bin'));
  assert.equal(failedRow.sha256, undefined);
  assert.equal(failedRow.result, undefined);

  const unknown = await status({ transferId: 'tr-nope' });
  assert.equal(unknown.isError, true);
});

test('an upload with a progress callback sends the same bytes and headers, and sees every chunk once', async () => {
  const { JulennyApiClient } = await import('../src/api-client.js');
  const body = Buffer.alloc(300_000, 7);
  const file = join(workdir, 'upload.bin');
  writeFileSync(file, body);
  let received = Buffer.alloc(0);
  let headers: Record<string, unknown> = {};
  const server = createServer((req, res) => {
    headers = req.headers;
    const parts: Buffer[] = [];
    req.on('data', (c: Buffer) => parts.push(c));
    req.on('end', () => { received = Buffer.concat(parts); res.writeHead(200); res.end(); });
  });
  await new Promise<void>((r) => server.listen(0, '127.0.0.1', r));
  after(() => server.close());
  const { port } = server.address() as AddressInfo;
  const hash = createHash('sha256');
  let last = 0;
  await new JulennyApiClient('k', 'http://127.0.0.1:1').putSignedUrlFromFile(
    `http://127.0.0.1:${port}/put`, file, 'application/octet-stream', '0,300000',
    (n, chunk) => { hash.update(chunk); last = n; },
  );
  assert.ok(received.equals(body));
  assert.equal(headers['content-length'], String(body.length));
  assert.equal(headers['x-goog-content-length-range'], '0,300000');
  assert.equal(headers['x-api-key'], undefined);
  assert.equal(last, body.length);
  assert.equal(hash.digest('hex'), sha(body));
});

test('next_step puts a running transfer of the permission first', async () => {
  const { registerGuideTools } = await import('../src/tools/guide.js');
  const handlers = new Map<string, Handler>();
  const server = { tool: (name: string, _d: string, _s: unknown, handler: Handler) => handlers.set(name, handler) };
  registerGuideTools(server as never, { get: async () => ({ role: 'dataOwner', isExpired: true }) } as never);
  const gate = deferred();
  const t = transfers.startOrJoin('next-step-download', meta({
    kind: 'download', verb: 'download_keysetup_message', permissionId: 'perm-ns', messageType: 'sum-round1-continue',
    path: join(workdir, 'ns.bin'),
  }), async (ctl) => { ctl.progress(60); await gate.promise; return {}; }).transfer;
  try {
    const r = textOf(await handlers.get('next_step')!({ permissionId: 'perm-ns' }));
    assert.equal(r.stage, 'expired');
    const actions = r.nextActions as string[];
    assert.equal(actions[0], `A transfer is running (download of sum-round1-continue, 0 MB of 0 MB, 60%): call transfer_status(transferId=${t.id}); do not start it again.`);
    const rows = r.transfers as Array<Record<string, unknown>>;
    assert.equal(rows.length, 1);
    assert.equal(rows[0].transferId, t.id);
    assert.equal(rows[0].result, undefined);
    for (const k of Object.keys(rows[0])) assert.ok(ALLOWED.has(k), `unexpected field ${k}`);
    // Another permission's transfers are not mentioned.
    const other = textOf(await handlers.get('next_step')!({ permissionId: 'perm-other' }));
    assert.equal(other.transfers, undefined);
  } finally {
    gate.resolve();
    await t.settled;
  }
});

test('next_step drops a failed keysetup transfer once the platform is past keysetup, and keeps other failures', async () => {
  const { registerGuideTools } = await import('../src/tools/guide.js');
  const handlers = new Map<string, Handler>();
  const server = { tool: (name: string, _d: string, _s: unknown, handler: Handler) => handlers.set(name, handler) };
  registerGuideTools(server as never, { get: async () => ({ role: 'dataOwner', isExpired: true }) } as never);
  const ks = transfers.startOrJoin('past-keysetup-download', meta({
    kind: 'download', verb: 'download_keysetup_message', permissionId: 'perm-past', messageType: 'relin-round2',
    path: join(workdir, 'past.bin'),
  }), async () => { throw new Error('download failed with HTTP 503'); }).transfer;
  const vk = transfers.startOrJoin('past-verify', meta({
    kind: 'download', verb: 'verify_keys', permissionId: 'perm-past', messageType: undefined, keyType: 'eval_sum_key',
    path: join(workdir, 'past-sum.bin'),
  }), async () => { throw new Error('download failed with HTTP 403'); }).transfer;
  await Promise.all([ks.settled, vk.settled]);
  const r = textOf(await handlers.get('next_step')!({ permissionId: 'perm-past' }));
  assert.equal(r.stage, 'expired');
  const rows = r.transfers as Array<Record<string, unknown>>;
  assert.deepEqual(rows.map((row) => row.transferId), [vk.id]);
  assert.match((r.nextActions as string[])[0], /^A transfer failed \(download of eval_sum_key\)/);
});

test('wait_for_partner notices when a local transfer finishes or fails', async () => {
  const { fingerprint } = await import('../src/tools/lib/wait-for-partner.js');
  const base = { ok: true, stage: 'keysetup-wait', keysetup: { state: 'in-progress', currentRound: 3 } };
  const running = { ...base, transfers: [{ transferId: 'tr-1', state: 'running', bytesDone: 10 }] };
  const moreBytes = { ...base, transfers: [{ transferId: 'tr-1', state: 'running', bytesDone: 99 }] };
  const failed = { ...base, transfers: [{ transferId: 'tr-1', state: 'failed' }] };
  assert.equal(fingerprint(running), fingerprint(moreBytes));
  assert.notEqual(fingerprint(running), fingerprint(failed));
  assert.notEqual(fingerprint(running), fingerprint(base));
});
