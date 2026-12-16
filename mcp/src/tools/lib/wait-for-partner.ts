// wait_for_partner: check the platform every 15 seconds, like the scripts do, and come back
// as soon as this side can act again.
//
// Without it, every step that depends on the other company ended with "TELL THE USER" and
// a person had to notice that the partner had acted and tell the agent to carry on, on both
// sides, for every round. The agent cannot do this itself: between turns it is idle, and the
// shortest wake-up it can schedule is about a minute. So the waiting lives here, inside one
// tool call. A tool call cannot block forever, so it gives up after maxMs and says so; the
// agent calls it again.
//
// "Can act again" is read off next_step's own answer: the same stage logic, so the two can
// never disagree about what is being waited for.

export type StepResult = Record<string, unknown> & { ok?: boolean; stage?: string; nextActions?: unknown };

/** next_step stages in which this side has nothing to do until someone else acts. */
export const WAITING_STAGES = new Set([
  'size-wait',
  'keysetup-wait',
  'keysetup-finalize-wait',
  // Both final keys are in and the platform is still registering them (about a minute or two).
  'keysetup-registering',
  'rotation-keysetup-wait',
  'await-peer-inputs',
  'await-trigger',
  'decrypt-wait',
  'running',
]);

export const isWaiting = (r: StepResult) => r.ok !== false && WAITING_STAGES.has(String(r.stage));

/** What, in a next_step answer, changes when the other party (or the platform) acts, or when
 *  one of this machine's own transfers finishes or fails: then the agent has something to do
 *  (collect the result, or restart), and waiting out the full window would only delay it. */
export function fingerprint(r: StepResult): string {
  const ks = (r.keysetup ?? null) as Record<string, unknown> | null;
  const local = Array.isArray(r.transfers)
    ? (r.transfers as Array<Record<string, unknown>>).map((t) => [t.transferId ?? null, t.state ?? null])
    : null;
  return JSON.stringify([
    r.stage ?? null,
    r.executionId ?? null,
    ks?.state ?? null,
    ks?.currentRound ?? null,
    ks?.waitingOn ?? null,
    ks?.roundsYouCanDoNow ?? null,
    r.roundsYouOwe ?? null,
    local,
  ]);
}

/** In a waiting stage, point the agent at wait_for_partner instead of "call next_step again". */
export function withWaitHint(r: StepResult, permissionId: string): StepResult {
  if (!isWaiting(r) || !Array.isArray(r.nextActions)) return r;
  const hint = `then call wait_for_partner(permissionId=${permissionId}): it checks the platform every 15 seconds and returns as soon as this side can act`;
  const actions = (r.nextActions as unknown[]).map(a => (a === 'then call next_step again' ? hint : a));
  if (!actions.includes(hint)) actions.push(hint);
  return { ...r, nextActions: actions };
}

export interface WaitOutcome {
  result: StepResult;
  /** true: something changed and this side can look again. */
  changed: boolean;
  /** true: still waiting after maxMs; call wait_for_partner again. */
  stillWaiting: boolean;
  checks: number;
  waitedMs: number;
}

export async function waitForChange(args: {
  check: () => Promise<StepResult>;
  intervalMs?: number;
  maxMs?: number;
  sleep?: (ms: number) => Promise<void>;
}): Promise<WaitOutcome> {
  const intervalMs = args.intervalMs ?? 15_000;
  const maxMs = args.maxMs ?? 45_000;
  const sleep = args.sleep ?? ((ms: number) => new Promise<void>(res => setTimeout(res, ms)));

  let result = await args.check();
  let checks = 1;
  // Nothing to wait for (or an error): answer straight away.
  if (!isWaiting(result)) return { result, changed: false, stillWaiting: false, checks, waitedMs: 0 };

  const start = fingerprint(result);
  let waitedMs = 0;
  while (waitedMs + intervalMs <= maxMs) {
    await sleep(intervalMs);
    waitedMs += intervalMs;
    result = await args.check();
    checks += 1;
    if (result.ok === false) return { result, changed: false, stillWaiting: false, checks, waitedMs };
    if (fingerprint(result) !== start) return { result, changed: true, stillWaiting: false, checks, waitedMs };
  }
  return { result, changed: false, stillWaiting: true, checks, waitedMs };
}
