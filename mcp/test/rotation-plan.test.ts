// Who publishes which rotation round. Run with: npm test (in mcp/).
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { planRotation, howToMake, rotationRounds, type ManifestEntry } from '../src/tools/lib/rotation-plan.js';

// The manifest as the platform builds it: the rotation rounds follow the six base keysetup rounds.
const manifest: ManifestEntry[] = [
  { round: 1, messageType: 'pk-share', expectedParty: 'both' },
  { round: 2, messageType: 'relin-round1', expectedParty: 'lead' },
  { round: 7, messageType: 'rotation-round1', expectedParty: 'lead' },
  { round: 8, messageType: 'rotation-round1-continue', expectedParty: 'main' },
  { round: 9, messageType: 'rotation-combine', expectedParty: 'both' },
];

const plan = (role: 'lead' | 'main', contributed: number[], status: string, isSolo = false) =>
  planRotation({ manifest, role, isSolo, contributed: new Set(contributed), status });

test('only the rotation rounds are read from the manifest, in order', () => {
  assert.deepEqual(rotationRounds(manifest).map((r) => r.round), [7, 8, 9]);
});

test('the lead never publishes round 8', () => {
  const p = plan('lead', [], 'awaiting-contributions');
  assert.deepEqual(p.mine.map((r) => r.round), [7, 9]);
  assert.ok(!p.owed.some((r) => r.messageType === 'rotation-round1-continue'));
});

test('the main never publishes round 7', () => {
  assert.deepEqual(plan('main', [], 'awaiting-contributions').mine.map((r) => r.round), [8, 9]);
});

test('a two-company run, step by step, from both sides', () => {
  // Nothing in yet: the lead goes first, the main waits for it.
  assert.deepEqual(plan('lead', [], 'awaiting-contributions').next,
    { kind: 'publish', round: 7, messageType: 'rotation-round1', param: 'leadContribution' });
  assert.deepEqual(plan('main', [], 'awaiting-contributions').next,
    { kind: 'wait', round: 8, messageType: 'rotation-round1-continue', waitingFor: { round: 7, messageType: 'rotation-round1', party: 'lead' } });

  // The lead's round 7 is in: the lead waits for the main's continuation, the main goes.
  assert.deepEqual(plan('lead', [7], 'owner-submitted').next,
    { kind: 'wait', round: 9, messageType: 'rotation-combine', waitingFor: { round: 8, messageType: 'rotation-round1-continue', party: 'main' } });
  assert.deepEqual(plan('main', [], 'owner-submitted').next,
    { kind: 'publish', round: 8, messageType: 'rotation-round1-continue', param: 'mainContribution' });

  // The main's round 8 is in: both publish their own combine.
  assert.deepEqual(plan('lead', [7], 'combining').next,
    { kind: 'publish', round: 9, messageType: 'rotation-combine', param: 'combined' });
  assert.deepEqual(plan('main', [8], 'combining').next,
    { kind: 'publish', round: 9, messageType: 'rotation-combine', param: 'combined' });

  // One side's combine is in: that side has nothing left; the other still owes its own.
  assert.deepEqual(plan('lead', [7, 9], 'combining').next, { kind: 'done' });
  assert.deepEqual(plan('main', [8], 'combining').owed.map((r) => r.round), [9]);
});

test('a solo self-test publishes all three and never waits', () => {
  const steps = [
    plan('lead', [], 'awaiting-contributions', true).next,
    plan('lead', [7], 'owner-submitted', true).next,
    plan('lead', [7, 8], 'combining', true).next,
    plan('lead', [7, 8, 9], 'complete', true).next,
  ];
  assert.deepEqual(steps.map((s) => (s.kind === 'publish' ? s.round : s.kind)), [7, 8, 9, 'done']);
});

test('a manifest without expectedParty falls back to the platform owners', () => {
  const bare = manifest.map(({ round, messageType }) => ({ round, messageType }));
  const p = planRotation({ manifest: bare, role: 'lead', isSolo: false, contributed: new Set(), status: 'awaiting-contributions' });
  assert.deepEqual(p.mine.map((r) => r.round), [7, 9]);
});

test('no rotation rounds yet (rule list not declared) means nothing to do', () => {
  const p = planRotation({ manifest: manifest.slice(0, 2), role: 'lead', isSolo: false, contributed: new Set(), status: 'awaiting-contributions' });
  assert.equal(p.next.kind, 'done');
});

test('the combine guidance puts the lead share first on both machines', () => {
  for (const role of ['lead', 'main'] as const) {
    const text = howToMake('rotation-combine', role, false);
    assert.match(text, /shareA=<(your|the lead's) rotation-round1/);
    assert.match(text, /shareB=<(the main's continuation|your rotation-round1-continue)/);
  }
});
