// Where a permission's executions stand, as next_step needs it.
//
// The platform ends a run in one of two states. A two-party run ends in 'awaiting-release':
// a party must release its partial decryption before the viewer can combine. A solo self-test
// ends in 'succeeded': there is nobody to release to, so the result is ready to decrypt at once.

export type Execution = { id: string; state: string };

const ENDED = new Set(['released', 'succeeded', 'awaiting-release', 'failed', 'completed', 'viewed', 'expired']);

/** The execution still being computed, if any. */
export function inFlightRun(execs: Execution[]): Execution | undefined {
  return execs.find(e => !ENDED.has(e.state));
}

/** For a solo self-test, the finished execution whose result is ready to decrypt. */
export function soloResultRun(execs: Execution[], isSolo: boolean): Execution | undefined {
  return isSolo ? execs.find(e => e.state === 'succeeded') : undefined;
}
