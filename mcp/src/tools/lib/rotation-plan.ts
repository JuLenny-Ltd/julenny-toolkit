// Who publishes which rotation round, and what each party does next.
//
// The platform's round manifest names the owner of every rotation round by KEYSETUP
// role: rotation-round1 is the lead's, rotation-round1-continue the main's, and
// rotation-combine is published by both. It refuses a round from the wrong party with a
// 409 ("rotation-round1-continue must be submitted by the keysetup main"). A solo
// self-test (internal grant) is one company holding both roles, so it publishes all three.
//
// So publishing all three rounds from one caller only works in a self-test; in a
// two-company run each party publishes its own. publish_rotation_key and next_step both
// plan from here, so what the agent is told and what the verb does cannot drift apart.

export type KeysetupRole = 'lead' | 'main';
export type RotationMessageType = 'rotation-round1' | 'rotation-round1-continue' | 'rotation-combine';
export type RotationParam = 'leadContribution' | 'mainContribution' | 'combined';

export interface ManifestEntry { round: number; messageType: string; expectedParty?: string }
export interface RotationRound { round: number; messageType: RotationMessageType; owner: KeysetupRole | 'both' }

export const ROTATION_ORDER: RotationMessageType[] = ['rotation-round1', 'rotation-round1-continue', 'rotation-combine'];

// Used only when a manifest entry carries no expectedParty. The values match the platform.
const DEFAULT_OWNER: Record<RotationMessageType, KeysetupRole | 'both'> = {
  'rotation-round1': 'lead',
  'rotation-round1-continue': 'main',
  'rotation-combine': 'both',
};

export const PARAM_FOR: Record<RotationMessageType, RotationParam> = {
  'rotation-round1': 'leadContribution',
  'rotation-round1-continue': 'mainContribution',
  'rotation-combine': 'combined',
};

const isRotationType = (t: string): t is RotationMessageType =>
  (ROTATION_ORDER as string[]).includes(t);

/** The rotation rounds in a keysetup manifest, in round order. Empty until the rule list is declared. */
export function rotationRounds(manifest: ManifestEntry[]): RotationRound[] {
  return manifest
    .filter((e) => isRotationType(e.messageType))
    .map((e) => {
      const messageType = e.messageType as RotationMessageType;
      const owner = e.expectedParty === 'lead' || e.expectedParty === 'main' || e.expectedParty === 'both'
        ? e.expectedParty
        : DEFAULT_OWNER[messageType];
      return { round: e.round, messageType, owner };
    })
    .sort((a, b) => a.round - b.round);
}

export type RotationNext =
  | { kind: 'done' }
  | { kind: 'publish'; round: number; messageType: RotationMessageType; param: RotationParam }
  | { kind: 'wait'; round: number; messageType: RotationMessageType; waitingFor: { round: number | null; messageType: RotationMessageType; party: KeysetupRole } };

export interface RotationPlan {
  /** Rounds this party publishes (all three in a self-test). */
  mine: RotationRound[];
  /** Rounds this party still owes, in order. */
  owed: RotationRound[];
  next: RotationNext;
}

/**
 * What this party does next. `contributed` holds the rounds THIS party has already
 * published; `status` is pendingRotationKeySetup.status from the platform:
 * 'awaiting-contributions' (nothing in), 'owner-submitted' (the lead's round 1 is in),
 * 'combining' (the main's continuation is in too), 'complete'.
 */
export function planRotation(args: {
  manifest: ManifestEntry[];
  role: KeysetupRole;
  isSolo: boolean;
  contributed: Set<number>;
  status: string;
}): RotationPlan {
  const rounds = rotationRounds(args.manifest);
  const mine = rounds.filter((r) => args.isSolo || r.owner === 'both' || r.owner === args.role);
  const owed = mine.filter((r) => !args.contributed.has(r.round));
  if (owed.length === 0) return { mine, owed, next: { kind: 'done' } };

  const n = owed[0];
  const roundOf = (t: RotationMessageType) => rounds.find((r) => r.messageType === t)?.round ?? null;

  // A solo caller holds both halves, so nothing it does waits on anyone else.
  if (!args.isSolo) {
    // The main's continuation chains on the lead's round 1: it cannot be made before that is in.
    if (n.messageType === 'rotation-round1-continue' && args.status === 'awaiting-contributions') {
      return { mine, owed, next: { kind: 'wait', round: n.round, messageType: n.messageType, waitingFor: { round: roundOf('rotation-round1'), messageType: 'rotation-round1', party: 'lead' } } };
    }
    // The combine needs the main's continuation. The main's own is in by the time it gets
    // here, so this only ever stops the lead.
    if (n.messageType === 'rotation-combine' && (args.status === 'awaiting-contributions' || args.status === 'owner-submitted')) {
      return { mine, owed, next: { kind: 'wait', round: n.round, messageType: n.messageType, waitingFor: { round: roundOf('rotation-round1-continue'), messageType: 'rotation-round1-continue', party: 'main' } } };
    }
  }
  return { mine, owed, next: { kind: 'publish', round: n.round, messageType: n.messageType, param: PARAM_FOR[n.messageType] } };
}

const SHARE_ORDER = "The lead's share is ALWAYS shareA and the main's is ALWAYS shareB, on both machines: "
  + 'both combined keys must be identical, or the platform never completes the rotation setup.';

/** How to build the file a rotation round publishes, worded for this party. */
export function howToMake(messageType: RotationMessageType, role: KeysetupRole, isSolo: boolean): string {
  const indices = 'indices = the platform-derived set from get_rotation_status';
  if (messageType === 'rotation-round1') {
    return `rotation_contribute(role='lead', secretKey=<${isSolo ? "the lead's" : 'your'} secret share>, ${indices}). `
      + 'Keep the output: the combine needs it as shareA.';
  }
  if (messageType === 'rotation-round1-continue') {
    return isSolo
      ? `rotation_contribute(role='main', secretKey=<the main's secret share>, ${indices}, peerShare=<the lead's rotation-round1 contribution>, jointPk=<joint public key>).`
      : "download_keysetup_message(messageType='rotation-round1') for the lead's round, then "
        + `rotation_contribute(role='main', secretKey=<your secret share>, ${indices}, peerShare=<the lead's round you downloaded>, jointPk=<joint public key>). `
        + 'Keep the output: the combine needs it as shareB.';
  }
  if (isSolo) {
    return `rotation_combine(shareA=<the lead's rotation-round1 contribution>, shareB=<the main's rotation-round1-continue contribution>, jointPk=<joint public key>). ${SHARE_ORDER}`;
  }
  return role === 'lead'
    ? "download_keysetup_message(messageType='rotation-round1-continue') for the main's round, then "
      + `rotation_combine(shareA=<your rotation-round1 contribution>, shareB=<the main's continuation you downloaded>, jointPk=<joint public key>). ${SHARE_ORDER}`
    : `rotation_combine(shareA=<the lead's rotation-round1 you downloaded>, shareB=<your rotation-round1-continue contribution>, jointPk=<joint public key>). ${SHARE_ORDER}`;
}
