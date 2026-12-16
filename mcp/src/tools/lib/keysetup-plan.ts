// Which keysetup rounds this party can do NOW, and which wait on the other party.
//
// The round manifest names who publishes each round, but not what a round needs first.
// next_step used to list every round this side owed and say "do them all now", which sent
// an agent polling for minutes on a round whose input the peer had not published yet (the
// lead's relin-round2 needs the main's relin-round1-continue and pk-share). This module
// adds the missing dependencies, from the shape of the protocol:
//
//   pk-share           lead: nothing.  main: the lead's pk-share (it chains on it).
//   <key>-round1       lead only: nothing from the peer.
//   <key>-round1-continue  main only: the lead's earlier rounds of the same key.
//   <key>-round2, rotation-combine  both: the peer's earlier rounds of the same key, and
//                      the peer's pk-share (the joint public key).
//
// Every round also needs this party's own pk-share (its secret share comes from it) and its
// own earlier rounds of the same key. Anything else (e.g. inline rotation-key-share-N) is
// treated as needing nothing from the peer.

export type KeysetupRole = 'lead' | 'main';

export interface ManifestRound {
  round: number;
  messageType: string;
  expectedParty: 'both' | 'lead' | 'main';
}

export interface KeysetupPlan {
  /** Rounds this side owes and has not published, in order. */
  owed: ManifestRound[];
  /** Owed rounds that can be done now, each with the peer messages to download first. */
  doNow: Array<{ round: ManifestRound; downloadFirst: ManifestRound[] }>;
  /** The first owed round that cannot be done yet, and the peer rounds it waits for. */
  waiting: { round: ManifestRound; needsFromPeer: ManifestRound[] } | null;
}

const isMine = (e: ManifestRound, role: KeysetupRole) => e.expectedParty === 'both' || e.expectedParty === role;

/** relin-round1 / relin-round1-continue / relin-round2 -> relin; rotation-combine -> rotation. */
export function keyFamily(messageType: string): string {
  if (messageType === 'pk-share') return 'pk';
  return messageType.replace(/-(round\d+(-continue)?|combine)$/, '');
}

function peerDeps(e: ManifestRound, manifest: ManifestRound[], role: KeysetupRole): ManifestRound[] {
  const peer: KeysetupRole = role === 'lead' ? 'main' : 'lead';
  const mt = e.messageType;
  const pk = manifest.filter(m => m.messageType === 'pk-share');
  const earlierSameKey = manifest.filter(m =>
    m.round < e.round && keyFamily(m.messageType) === keyFamily(mt) && isMine(m, peer));

  if (mt === 'pk-share') return role === 'main' ? pk : [];
  if (mt.endsWith('-continue')) return earlierSameKey;
  if (/-round2$/.test(mt) || mt === 'rotation-combine') {
    return [...pk, ...earlierSameKey].filter((m, i, a) => a.findIndex(x => x.round === m.round) === i);
  }
  return [];
}

function ownDeps(e: ManifestRound, manifest: ManifestRound[], role: KeysetupRole): ManifestRound[] {
  return manifest.filter(m => isMine(m, role) && m.round < e.round
    && (m.messageType === 'pk-share' || keyFamily(m.messageType) === keyFamily(e.messageType)));
}

export function planKeysetup(args: {
  manifest: ManifestRound[];
  role: KeysetupRole;
  myRounds: Set<number>;
  peerRounds: Set<number>;
}): KeysetupPlan {
  const { manifest, role, myRounds, peerRounds } = args;
  const sorted = [...manifest].sort((a, b) => a.round - b.round);
  const owed = sorted.filter(e => isMine(e, role) && !myRounds.has(e.round));

  const have = new Set(myRounds);
  const doNow: KeysetupPlan['doNow'] = [];
  let waiting: KeysetupPlan['waiting'] = null;
  for (const e of owed) {
    const fromPeer = peerDeps(e, sorted, role);
    const missingPeer = fromPeer.filter(m => !peerRounds.has(m.round));
    const ownReady = ownDeps(e, sorted, role).every(m => have.has(m.round));
    if (missingPeer.length === 0 && ownReady) {
      doNow.push({ round: e, downloadFirst: fromPeer });
      have.add(e.round);
    } else if (!waiting) {
      // A round blocked only by this side's own earlier round is not "waiting on the
      // peer": name the peer round that is actually missing further down the chain.
      const chainMissing = missingPeer.length > 0 ? missingPeer
        : ownDeps(e, sorted, role).filter(m => !have.has(m.round))
            .flatMap(m => peerDeps(m, sorted, role)).filter(m => !peerRounds.has(m.round));
      waiting = { round: e, needsFromPeer: chainMissing };
    }
  }
  return { owed, doNow, waiting };
}
