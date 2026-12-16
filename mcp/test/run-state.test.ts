// Which execution next_step treats as running, and when a self-test is ready to decrypt.
// Run with: npm test (in mcp/).
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { inFlightRun, soloResultRun } from '../src/tools/lib/run-state.js';

test('a finished self-test is not running', () => {
  const execs = [{ id: 'e1', state: 'succeeded' }];
  assert.equal(inFlightRun(execs), undefined);
});

test('a finished self-test is ready to decrypt', () => {
  const execs = [{ id: 'e1', state: 'succeeded' }];
  assert.equal(soloResultRun(execs, true)?.id, 'e1');
});

test('a two-party run never takes the self-test path', () => {
  const execs = [{ id: 'e1', state: 'succeeded' }];
  assert.equal(soloResultRun(execs, false), undefined);
});

test('a two-party run awaiting release is not running', () => {
  const execs = [{ id: 'e1', state: 'awaiting-release' }];
  assert.equal(inFlightRun(execs), undefined);
  assert.equal(soloResultRun(execs, false), undefined);
});

test('a run still computing is running, for both kinds', () => {
  for (const state of ['queued', 'computing']) {
    const execs = [{ id: 'e1', state }];
    assert.equal(inFlightRun(execs)?.id, 'e1');
    assert.equal(soloResultRun(execs, true), undefined);
  }
});

test('ended runs are not running', () => {
  for (const state of ['released', 'failed', 'completed', 'viewed', 'expired']) {
    assert.equal(inFlightRun([{ id: 'e1', state }]), undefined, state);
  }
});
