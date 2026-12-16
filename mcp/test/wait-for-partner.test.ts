// wait_for_partner's loop, with a fake clock. Run with: npm test (in mcp/).
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { waitForChange, withWaitHint, isWaiting, type StepResult } from '../src/tools/lib/wait-for-partner.js';

// Answers a scripted sequence of next_step results; the sleep only counts time.
function scripted(results: StepResult[]) {
  let i = 0;
  const slept: number[] = [];
  return {
    check: async () => results[Math.min(i++, results.length - 1)],
    sleep: async (ms: number) => { slept.push(ms); },
    slept,
    calls: () => i,
  };
}

const waiting: StepResult = { ok: true, stage: 'keysetup-wait', keysetup: { state: 'awaiting-contributions', currentRound: 1 } };

test('returns at once when there is nothing to wait for', async () => {
  const s = scripted([{ ok: true, stage: 'run' }]);
  const o = await waitForChange({ check: s.check, sleep: s.sleep });
  assert.equal(o.changed, false);
  assert.equal(o.stillWaiting, false);
  assert.equal(o.checks, 1);
  assert.deepEqual(s.slept, []);
});

test('returns as soon as the partner acts', async () => {
  const s = scripted([waiting, waiting, { ok: true, stage: 'keysetup', keysetup: { state: 'awaiting-contributions', currentRound: 3 } }]);
  const o = await waitForChange({ check: s.check, sleep: s.sleep });
  assert.equal(o.changed, true);
  assert.equal(o.result.stage, 'keysetup');
  assert.equal(o.checks, 3);
  assert.equal(o.waitedMs, 30_000);
});

test('a change inside the same stage counts (a new round landed)', async () => {
  const s = scripted([waiting, { ...waiting, keysetup: { state: 'awaiting-contributions', currentRound: 2 } }]);
  const o = await waitForChange({ check: s.check, sleep: s.sleep });
  assert.equal(o.changed, true);
  assert.equal(o.result.stage, 'keysetup-wait');
});

test('gives up after maxMs and says so, checking every 15 seconds', async () => {
  const s = scripted([waiting]);
  const o = await waitForChange({ check: s.check, sleep: s.sleep });
  assert.equal(o.changed, false);
  assert.equal(o.stillWaiting, true);
  assert.deepEqual(s.slept, [15_000, 15_000, 15_000]);
  assert.equal(o.checks, 4);
});

test('an error while waiting is returned, not retried', async () => {
  const s = scripted([waiting, { ok: false, error: 'platform unreachable' }]);
  const o = await waitForChange({ check: s.check, sleep: s.sleep });
  assert.equal(o.result.ok, false);
  assert.equal(o.stillWaiting, false);
  assert.equal(o.checks, 2);
});

test('waiting stages point at wait_for_partner instead of next_step', () => {
  const r = withWaitHint({ ...waiting, nextActions: ['TELL THE USER to ask the other party', 'then call next_step again'] }, 'p1');
  const actions = r.nextActions as string[];
  assert.equal(actions.length, 2);
  assert.match(actions[1], /^then call wait_for_partner\(permissionId=p1\)/);
  assert.ok(!actions.includes('then call next_step again'));
});

test('non-waiting stages are left alone', () => {
  const r = { ok: true, stage: 'run', nextActions: ['trigger_execution'] };
  assert.deepEqual(withWaitHint(r, 'p1'), r);
  assert.equal(isWaiting(r), false);
});
