// Which keysetup rounds a party can do now. Run with: npm test (in mcp/).
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { planKeysetup, keyFamily, type ManifestRound } from '../src/tools/lib/keysetup-plan.js';

// The manifest as the platform builds it for relinearization + sum.
const manifest: ManifestRound[] = [
  { round: 1, messageType: 'pk-share', expectedParty: 'both' },
  { round: 2, messageType: 'relin-round1', expectedParty: 'lead' },
  { round: 3, messageType: 'relin-round1-continue', expectedParty: 'main' },
  { round: 4, messageType: 'relin-round2', expectedParty: 'both' },
  { round: 5, messageType: 'sum-round1', expectedParty: 'lead' },
  { round: 6, messageType: 'sum-round1-continue', expectedParty: 'main' },
];

const plan = (role: 'lead' | 'main', mine: number[], peer: number[]) =>
  planKeysetup({ manifest, role, myRounds: new Set(mine), peerRounds: new Set(peer) });
const rounds = (xs: Array<{ round: ManifestRound }>) => xs.map(x => x.round.round);

test('key families', () => {
  assert.equal(keyFamily('relin-round1-continue'), 'relin');
  assert.equal(keyFamily('relin-round2'), 'relin');
  assert.equal(keyFamily('rotation-combine'), 'rotation');
  assert.equal(keyFamily('pk-share'), 'pk');
});

test('lead at the start does 1, 2 and 5, and waits on the main for 4 (the reported bug)', () => {
  const p = plan('lead', [], []);
  assert.deepEqual(p.owed.map(r => r.round), [1, 2, 4, 5]);
  assert.deepEqual(rounds(p.doNow), [1, 2, 5]);
  assert.equal(p.waiting?.round.round, 4);
  assert.deepEqual(p.waiting?.needsFromPeer.map(r => r.messageType), ['pk-share', 'relin-round1-continue']);
});

test('lead can do round 4 once the main published 1 and 3, downloading both first', () => {
  const p = plan('lead', [1, 2, 5], [1, 3]);
  assert.deepEqual(rounds(p.doNow), [4]);
  assert.deepEqual(p.doNow[0].downloadFirst.map(r => r.round), [1, 3]);
  assert.equal(p.waiting, null);
});

test('main can do nothing before the lead published its pk-share', () => {
  const p = plan('main', [], []);
  assert.deepEqual(rounds(p.doNow), []);
  assert.equal(p.waiting?.round.round, 1);
  assert.deepEqual(p.waiting?.needsFromPeer.map(r => r.messageType), ['pk-share']);
});

test('main with the lead at 1, 2, 5 does everything it owes in one go', () => {
  const p = plan('main', [], [1, 2, 5]);
  assert.deepEqual(rounds(p.doNow), [1, 3, 4, 6]);
  assert.deepEqual(p.doNow.find(d => d.round.round === 3)?.downloadFirst.map(r => r.round), [2]);
  assert.deepEqual(p.doNow.find(d => d.round.round === 6)?.downloadFirst.map(r => r.round), [5]);
  assert.equal(p.waiting, null);
});

test('main with only the lead pk-share does round 1 and waits for relin-round1', () => {
  const p = plan('main', [], [1]);
  assert.deepEqual(rounds(p.doNow), [1]);
  assert.equal(p.waiting?.round.round, 3);
  assert.deepEqual(p.waiting?.needsFromPeer.map(r => r.messageType), ['relin-round1']);
});

test('nothing owed once every round is in', () => {
  const p = plan('lead', [1, 2, 4, 5], [1, 3, 4, 6]);
  assert.deepEqual(p.owed, []);
  assert.deepEqual(p.doNow, []);
  assert.equal(p.waiting, null);
});
