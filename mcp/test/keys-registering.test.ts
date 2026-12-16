// While the platform registers both final keys (a minute or two after the second company
// submits them) it reports them as missing, with keysetup complete and an empty key list.
// next_step and verify_keys must say "wait", and wait_for_partner must wait, instead of
// sending the agent to redo the key rounds. Run with: npm test (in mcp/).
import { test, after } from 'node:test';
import assert from 'node:assert/strict';
import { mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { registerGuideTools } from '../src/tools/guide.js';
import { registerPipelineTools } from '../src/tools/pipeline.js';
import { isWaiting } from '../src/tools/lib/wait-for-partner.js';

const workdir = mkdtempSync(join(tmpdir(), 'jl-registering-'));
process.env.JULENNY_WORKDIR = workdir;
after(() => rmSync(workdir, { recursive: true, force: true }));

type Handler = (args: Record<string, unknown>) => Promise<{ content: Array<{ text: string }>; isError?: boolean }>;
const textOf = (r: { content: Array<{ text: string }> }) => JSON.parse(r.content[0].text) as Record<string, unknown>;

const missingKeysPermission = {
  role: 'dataConsumer', resultVisibility: 'dataConsumer', status: 'active', keysetupState: 'complete',
  fheFunction: 'joint-record-overlap-large-itemized', functionVersion: '1.0.0',
  runReadiness: {
    canRun: false, code: 'missing-eval-key', missingEvalKeys: ['relinearization', 'sum'],
    reason: 'This collaboration has no relinearization and sum key, which this function needs.',
  },
};

function tools(manifest: Record<string, unknown>) {
  const handlers = new Map<string, Handler>();
  const server = { tool: (name: string, _d: string, _s: unknown, handler: Handler) => handlers.set(name, handler) };
  const api = {
    get: async (path: string) => (path.endsWith('/key-manifest') ? manifest : missingKeysPermission),
  };
  registerGuideTools(server as never, api as never);
  registerPipelineTools(server as never, api as never);
  return handlers;
}

test('next_step says the final keys are still being registered when keysetup is complete and no key is listed', async () => {
  const handlers = tools({ keysetupState: 'complete', keys: {} });
  const r = textOf(await handlers.get('next_step')!({ permissionId: 'perm-reg' }));
  assert.equal(r.stage, 'keysetup-registering');
  assert.equal(r.missingEvalKeys, undefined);
  assert.match(String(r.summary), /still registering/);
  assert.match(String(r.summary), /Do not redo any key-setup round/);
  // A waiting stage: wait_for_partner polls in it, and the hint points there.
  assert.equal(isWaiting(r), true);
  assert.match(JSON.stringify(r.nextActions), /wait_for_partner/);
  // The wait has an end: after about 5 minutes the agent tells the user instead.
  assert.match(String(r.summary), /about 5 minutes, stop and TELL THE USER/);
  assert.match(JSON.stringify(r.nextActions), /about 5 minutes/);
});

// A solo self-test starts with keysetup complete and no keys: the same picture as a
// registration in progress, but there is no partner, and it must build its own keys.
test('a solo self-test with no keys is never told to wait for registration', async () => {
  const handlers = new Map<string, Handler>();
  const server = { tool: (name: string, _d: string, _s: unknown, handler: Handler) => handlers.set(name, handler) };
  registerGuideTools(server as never, {
    get: async (path: string) => (path.endsWith('/key-manifest')
      ? { keysetupState: 'complete', keys: {} }
      : { ...missingKeysPermission, grantType: 'internal' }),
  } as never);
  const r = textOf(await handlers.get('next_step')!({ permissionId: 'perm-solo' }));
  assert.equal(r.stage, 'keysetup-augment');
  assert.deepEqual(r.missingEvalKeys, ['relinearization', 'sum']);
});

test('next_step still asks for the missing key rounds when the collaboration lists the keys it has', async () => {
  const handlers = tools({
    keysetupState: 'complete',
    keys: { joint_public_key: { sha256Hex: 'ab'.repeat(32), sizeBytes: 10, verified: 'both-parties' } },
  });
  const r = textOf(await handlers.get('next_step')!({ permissionId: 'perm-aug' }));
  assert.equal(r.stage, 'keysetup-augment');
  assert.deepEqual(r.missingEvalKeys, ['relinearization', 'sum']);
  assert.equal(isWaiting(r), false);
});

test('next_step keeps its old answer when the key list cannot be read', async () => {
  const handlers = new Map<string, Handler>();
  const server = { tool: (name: string, _d: string, _s: unknown, handler: Handler) => handlers.set(name, handler) };
  registerGuideTools(server as never, {
    get: async (path: string) => {
      if (path.endsWith('/key-manifest')) throw new Error('HTTP 500');
      return missingKeysPermission;
    },
  } as never);
  const r = textOf(await handlers.get('next_step')!({ permissionId: 'perm-err' }));
  assert.equal(r.stage, 'keysetup-augment');
});

test('verify_keys says to wait while the final keys are being registered', async () => {
  const handlers = tools({ keysetupState: 'complete', keys: {} });
  const r = textOf(await handlers.get('verify_keys')!({ permissionId: 'perm-reg', repair: false }));
  assert.equal(r.checked, 0);
  assert.match(String(r.summary), /still registering/);
  assert.match(String(r.summary), /wait_for_partner/);

  const early = tools({ keysetupState: 'in-progress', keys: {} });
  const e = textOf(await early.get('verify_keys')!({ permissionId: 'perm-early', repair: false }));
  assert.match(String(e.summary), /Finish keysetup first/);
});
