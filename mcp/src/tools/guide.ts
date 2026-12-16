// next_step - the navigation verb. Given a permissionId, it reads LIVE platform
// state (permission detail, keysetup manifest, declared inputs, executions) and
// returns the caller's current stage plus the exact next verb(s) to call. It is
// a family-1 read only: no crypto, no secret material, no plaintext. It does not
// replace the per-verb security checks (the platform stays the backstop); it
// just lets an agent navigate the flow without carrying the scripts.
//
// Stage model mirrors the server instructions block:
//   discover -> keysetup -> provide-inputs -> run -> decrypt
//
// TWO ROLES, and they are independent. Never assume "owner == keysetup LEAD".
//
//   the DATA role     permission.role: 'dataOwner' | 'dataConsumer'. Per PERMISSION.
//                     Says whose data goes in, who triggers, and which function-def
//                     inputs are yours ('dataOwner' | 'queryAnalyst').
//   the KEYSETUP role /keysetup yourKeysetupRole: 'lead' | 'main'. Per JOINT KEY,
//                     fixed when that key was built. Says which half of the ceremony
//                     this machine performs, which rounds it owes, and - critically -
//                     which flag its partial decryption carries.
//
// They agree whenever a collaboration only runs permissions in the direction it was
// created in. They stop agreeing the moment one is created the other way round, and
// a partial decryption produced with the wrong flag is not an error: it is a wrong
// answer. The scripts got a missing file as a warning; an agent passes the filename
// itself, so there is nothing here to go wrong loudly.
//
// participants{} on the keysetup response is keyed by the DATA role, because it is
// just "which collaboration id is mine". expectedParty on the round manifest is the
// KEYSETUP role. Two different lookups, deliberately.

import { McpServer } from '@modelcontextprotocol/sdk/server/mcp.js';
import { z } from 'zod';
import { JulennyApiClient } from '../api-client.js';
import { waitForChange, withWaitHint, type StepResult } from './lib/wait-for-partner.js';
import { planRotation, howToMake, type ManifestEntry } from './lib/rotation-plan.js';
import { inFlightRun, soloResultRun } from './lib/run-state.js';
import { planKeysetup } from './lib/keysetup-plan.js';
import { statedLimitSentence, statedValueLimit } from './lib/stated-limit.js';
import { transfers, transferView, transferLabel, progressText, FAILED_TRANSFER_LISTED_MS } from './lib/transfers.js';

// The next_step stages of keysetup, and the verbs whose transfers belong to it.
const KEYSETUP_STAGES = new Set([
  'keysetup', 'keysetup-wait', 'keysetup-finalize', 'keysetup-finalize-wait', 'keysetup-augment',
  'keysetup-registering',
]);
const KEYSETUP_VERBS = new Set([
  'publish_keysetup_message', 'download_keysetup_message', 'publish_final_keys', 'publish_rotation_key',
]);

const ok = (obj: Record<string, unknown>) => ({
  content: [{ type: 'text' as const, text: JSON.stringify({ ok: true, ...obj }, null, 2) }],
});
const fail = (error: string, extra: Record<string, unknown> = {}) => ({
  content: [{ type: 'text' as const, text: JSON.stringify({ ok: false, error, ...extra }, null, 2) }],
  isError: true,
});

interface RoundEntry { round: number; messageType: string; description: string; expectedParty: 'both' | 'lead' | 'main'; }

export function registerGuideTools(server: McpServer, api: JulennyApiClient) {
  // The platform's key list is empty while keysetup reads complete: the final keys are
  // submitted and still being registered. Any failure to tell reads as "not registering", so
  // the caller falls back to what it did before.
  const finalKeysStillRegistering = async (permissionId: string): Promise<boolean> => {
    try {
      const m = await api.get(`/api/fhe-permissions/${permissionId}/key-manifest`) as {
        keysetupState?: string; keys?: Record<string, unknown> | null;
      };
      return m?.keysetupState === 'complete' && Object.keys(m.keys ?? {}).length === 0;
    } catch {
      return false;
    }
  };

  // next_step's logic, shared with wait_for_partner so the two always agree on what a
  // stage is waiting for.
  const computeNextStep = async (p: { permissionId: string }) => {
      try {
        const perm = await api.get(`/api/fhe-permissions/${p.permissionId}`);

        const role: string = perm.role; // 'dataOwner' | 'dataConsumer'
        // DATA role. Used for the function-def inputs, for result visibility, and to
        // index participants{}, which is keyed that way.
        const myParty: 'owner' | 'consumer' = role === 'dataOwner' ? 'owner' : 'consumer';
        const fnRole: string = role === 'dataOwner' ? 'dataOwner' : 'queryAnalyst';
        const amViewer: boolean = perm.resultVisibility === role;

        // The KEYSETUP role, fetched at most once and only when a stage needs it.
        // Null on joint keys built before the platform recorded a lead; those are not
        // backfilled, so fall back to the old assumption, right wherever the roles agree.
        let keysetupRoleCache: 'lead' | 'main' | null = null;
        const keysetupRole = async (): Promise<'lead' | 'main'> => {
          if (keysetupRoleCache) return keysetupRoleCache;
          try {
            const k = await api.get(`/api/fhe-permissions/${p.permissionId}/keysetup`);
            if (k?.yourKeysetupRole === 'lead' || k?.yourKeysetupRole === 'main') {
              const fromPlatform: 'lead' | 'main' = k.yourKeysetupRole;
              keysetupRoleCache = fromPlatform;
              return fromPlatform;
            }
          } catch { /* fall through to the data-role assumption */ }
          const assumed: 'lead' | 'main' = role === 'dataOwner' ? 'lead' : 'main';
          keysetupRoleCache = assumed;
          return assumed;
        };

        // An INTERNAL grant is a solo self-test: one company on both sides. It follows a
        // different sequence (see SOLO SELF-TEST in the server instructions) and, critically,
        // its keysetup is reported COMPLETE at creation while holding no keys. The stage
        // machine below is built for the two-party flow, so flag the difference rather than
        // silently routing a solo caller down it.
        const isSolo = perm.grantType === 'internal';

        // A large-dataset permission's size: null for every other function. While it is only
        // proposed, the size-confirm / size-wait stages below say so; once confirmed it rides on
        // every stage, so the user can always see what the permission was set up for.
        const datasetSize = (perm as { datasetSize?: { size?: string; status?: string } | null }).datasetSize;

        const base = {
          permissionId: p.permissionId,
          role,
          resultVisibility: perm.resultVisibility,
          youAre: isSolo ? 'both parties (solo self-test)' : (amViewer ? 'result viewer' : 'result releaser'),
          function: perm.fheFunction,
          functionVersion: perm.functionVersion,
          ...(datasetSize?.status === 'confirmed' && datasetSize.size
            ? { datasetSize: `Up to ${datasetSize.size} records, confirmed by both companies` } : {}),
          ...(isSolo ? {
            grantType: 'internal',
            soloWarning: 'SOLO SELF-TEST. Keysetup shows complete but this grant may hold NO KEYS - that is how internal grants are created. Before encrypting or running, confirm you have built and registered the joint public key and the final relinearization key yourself (SOLO SELF-TEST in the server instructions). Skipping that spends a credit and fails inside the engine. There is no release step and no peer to wait for; decrypt with TWO partial_decrypt calls (one per secret share) and decrypt_result.',
          } : {}),
        };

        // ---- expiry / terminal ----
        if (perm.isExpired || perm.status === 'expired') {
          return ok({ ...base, stage: 'expired', summary: 'This permission has expired; no further actions are possible.', nextActions: [] });
        }

        // ---- A large-dataset size the partner has not confirmed yet ----
        // Nothing is set up or encrypted against it until it is: the partner may still increase it.
        if (datasetSize?.status === 'proposed') {
          return role === 'dataConsumer'
            ? ok({ ...base, stage: 'size-confirm', summary: `TELL THE USER: Confirm the dataset size first: your partner proposed up to ${datasetSize.size} records.`, nextActions: ['ASK THE USER which file in the working folder holds their data for this permission (its name only, never its contents)', 'confirm_dataset_size(permissionId, dataFile): the local toolkit checks the file and confirms the size, or increases it if the file is larger; you learn only the size', 'then call next_step again'] })
            : ok({ ...base, stage: 'size-wait', summary: `TELL THE USER: Waiting for your partner to confirm the dataset size (up to ${datasetSize.size} records). Encryption can start once it's confirmed.`, nextActions: ['TELL THE USER to ask their partner to confirm the dataset size', 'then call next_step again'] });
        }
        // The size to encrypt against, once both sides have settled it.
        const confirmedSize = datasetSize?.status === 'confirmed' ? datasetSize.size : undefined;

        // ---- A key the COLLABORATION does not have ----
        //
        // Reached with keysetup COMPLETE and the permission active, so every stage below
        // would happily walk past it: the joint key genuinely exists, it was just built for
        // a function needing fewer evaluation keys than this one needs. The rounds that make
        // the missing key have to be run first, by BOTH parties, and until they are every
        // run is refused.
        //
        // Checked before the keysetup stage because that stage only fires when keysetup is
        // unfinished, which this is not.
        const readiness = perm.runReadiness as { canRun?: boolean; code?: string; reason?: string; missingEvalKeys?: string[] } | undefined;
        if (readiness && readiness.code === 'missing-eval-key') {
          // For a minute or two after the second company submits its final keys, the platform
          // is still registering them and reports them as missing, with keysetup complete and
          // an empty key list. A collaboration that really lacks a key still lists the keys it
          // has, so an empty list here means wait, never redo the rounds.
          // Not for a solo self-test: it starts complete with no keys, and has no partner to wait
          // for; it builds its own keys (keysetup-augment below).
          if (!isSolo && await finalKeysStillRegistering(p.permissionId)) {
            return ok({
              ...base,
              stage: 'keysetup-registering',
              summary: 'Both companies have submitted their final keys, and the platform is still registering them. '
                + 'This takes a minute or two. Do not redo any key-setup round: call wait_for_partner until the stage moves on. '
                + 'If it has not moved on after about 5 minutes, stop and TELL THE USER that the platform has not finished '
                + 'registering the final keys.',
              nextActions: [
                'wait_for_partner(permissionId) until the stage moves on',
                'do not run any key-setup round or publish_final_keys again: the keys are already submitted',
                'if the stage has not moved on after about 5 minutes, stop and TELL THE USER the platform has not finished registering the final keys',
              ],
            });
          }
          const missing = readiness.missingEvalKeys ?? [];
          const rounds = missing.includes('sum')
            ? "sum-round1 (owner, round 5) then sum-round1-continue (consumer, round 6)"
            : "the rounds this key needs, from the keysetup round manifest";
          return ok({
            ...base,
            stage: 'keysetup-augment',
            missingEvalKeys: missing,
            summary: readiness.reason
              ?? `This collaboration is missing: ${missing.join(', ')}. Both parties must build it before this permission can run.`,
            nextActions: [
              `sum_contribute / the matching contribute verb for: ${missing.join(', ')}, using the secret share you ALREADY have. Do not run keysetup_contribute again - it would make a new share that does not match this collaboration's joint key.`,
              `publish_keysetup_message for ${rounds}.`,
              'publish_final_keys with the newly built key once both sides have contributed. It is merged into the collaboration, so every later permission gets it too.',
              'TELL THE USER the other party has to do their half as well; this cannot complete from one side.',
            ],
          });
        }

        // ---- STAGE 1: keysetup (permission not active, OR keysetup unfinished) ----
        //
        // Gate on keysetupState as well as status. A permission can be
        // status:'active' - a valid, granted permission - while its joint keys
        // are still being built. Checking status alone skipped this entire stage
        // and reported 'provide-inputs', sending the agent to encrypt under a
        // joint key that does not exist yet. run.sh branches on keysetupState for
        // exactly this reason.
        const ksState = String(perm.keysetupState || '');
        const keysetupUnfinished = ksState !== '' && ksState !== 'complete';
        if (perm.status !== 'active' || keysetupUnfinished) {
          let ks: any;
          try { ks = await api.get(`/api/fhe-permissions/${p.permissionId}/keysetup`); }
          catch {
            return ok({ ...base, stage: 'keysetup', summary: `Keysetup is in progress (permission status: ${perm.status}). Follow STAGE 1 in the server instructions.`, nextActions: ['register_signing_key (once per crypto context)', 'keysetup_contribute / relin_contribute per round', 'publish_keysetup_message / download_keysetup_message to exchange'] });
          }

          // participants{} is keyed by the DATA role: this is only "my collaboration id".
          const myCollab: string | undefined = ks?.participants?.[myParty]?.collaborationId;
          const myContribs: number[] = (myCollab && ks.contributions?.[myCollab]) || [];

          // The KEYSETUP role, straight from the platform. Null on joint keys built
          // before it was recorded; those are not backfilled, so fall back to the old
          // assumption, which is right wherever the two roles agree.
          const myKeysetupRole: 'lead' | 'main' =
            (ks?.yourKeysetupRole === 'lead' || ks?.yourKeysetupRole === 'main')
              ? ks.yourKeysetupRole
              : (role === 'dataOwner' ? 'lead' : 'main');
          keysetupRoleCache = myKeysetupRole;

          // The platform spells this 'awaiting-finalization' (lower, hyphen); this branch
          // compared against 'AWAITING_FINALIZATION' and so NEVER fired. Execution fell
          // through to the round-manifest lookup, where finalization sits at currentRound 5
          // in a manifest of 4 rounds, found no entry, and reported "BLOCKED on the other
          // party" - sending the side that owed the finalize off to chase the side that was
          // already waiting for it. Normalise instead of swapping the literal, so either
          // spelling works.
          const ksStateNorm = String(ks.state || '').toUpperCase().replace(/-/g, '_');
          if (ksStateNorm === 'AWAITING_FINALIZATION') {
            const iFinalized = !!(myCollab && ks.finalKeySubmissions?.[myCollab]);
            if (iFinalized) {
              return ok({ ...base, stage: 'keysetup-finalize-wait', keysetup: { state: ks.state }, summary: 'You have submitted final keys. BLOCKED on the other party to finalize theirs before the permission activates. TELL THE USER to ask them to run their finalize step; polling alone will not unblock it.', nextActions: ['TELL THE USER to ask the other party to finalize', 'then call next_step again'] });
            }
            // publish_final_keys takes finished keys, and nothing else said how to finish them:
            // the agent had to discover the downloads and the combine calls on its own.
            const needsSum = Array.isArray(ks.requiredEvalKeys) && ks.requiredEvalKeys.includes('sum');
            const iLead = myKeysetupRole === 'lead';
            return ok({ ...base, stage: 'keysetup-finalize', keysetup: { state: ks.state }, summary: 'All keysetup rounds are in. Combine the final keys, then publish them.', nextActions: [
              `download_keysetup_message for the other party's relin-round2${iLead ? ", and their pk-share (the joint public key) and relin-round1-continue if you do not have them yet" : ', and their relin-round1 if you do not have it yet'}`,
              'relin_combine(leadRound2, mainRound2, leadRound1, mainRound1, jointPk, output) for the final relin key',
              ...(needsSum ? [`sum_combine(shareA=the LEAD's sum-round1, shareB=the MAIN's sum-round1-continue, jointPk, output) for the final sum key${iLead ? " (download the other party's sum-round1-continue first)" : ''}`] : []),
              `publish_final_keys(keys: joint_public_key, joint_relin_key${needsSum ? ', eval_sum_key' : ''}). NOT a rotation key: if requiredEvalKeys lists rotation, that key has its own rounds after the rule-list input is declared, published with publish_rotation_key; next_step names them when they open.`,
            ] });
          }

          const entry: RoundEntry | undefined = (ks.roundManifest || []).find((e: RoundEntry) => e.round === ks.currentRound);
          const ksInfo = { state: ks.state, currentRound: ks.currentRound, totalRounds: ks.totalRounds, round: entry ? { messageType: entry.messageType, description: entry.description, expectedParty: entry.expectedParty } : null };

          // Report the rounds this party can do NOW, not just currentRound and not every round
          // it owes.
          //
          // currentRound only advances once the round it names is satisfied by BOTH sides, so
          // it sits on a round the peer owes even when a later round is ours alone. Gating on it
          // stopped an agent one message short. Listing every owed round overshot the other
          // way: "do them all now" sent the lead after relin-round2, which needs the main's
          // relin-round1-continue, and it polled for a message that could not exist yet.
          // planKeysetup knows which round needs which peer message.
          const peerParty: 'owner' | 'consumer' = myParty === 'owner' ? 'consumer' : 'owner';
          const peerCollab: string | undefined = ks?.participants?.[peerParty]?.collaborationId;
          const peerContribs: number[] = (peerCollab && ks.contributions?.[peerCollab]) || [];
          const plan = planKeysetup({
            manifest: ks.roundManifest || [],
            role: myKeysetupRole,
            myRounds: new Set(myContribs),
            peerRounds: new Set(peerContribs),
          });
          const label = (e: { round: number; messageType: string }) => `round ${e.round} (${e.messageType})`;
          const waitingNote = plan.waiting
            ? `Your ${label(plan.waiting.round)} needs the other party's ${plan.waiting.needsFromPeer.map(label).join(' and ') || 'next message'}, which they have not published yet.`
            : '';
          const keysetupInfo = {
            ...ksInfo,
            roundsYouCanDoNow: plan.doNow.map(d => ({ round: d.round.round, messageType: d.round.messageType })),
            waitingOn: plan.waiting
              ? { yourRound: plan.waiting.round.round, theirRounds: plan.waiting.needsFromPeer.map(m => ({ round: m.round, messageType: m.messageType })) }
              : null,
          };

          if (plan.doNow.length > 0) {
            // The platform refuses every keysetup message until a signing key is registered,
            // so once this side has published anything, it has one: stop repeating the step.
            const signingStep = myContribs.length === 0
              ? ['register_signing_key first, once per crypto context (the platform refuses keysetup messages without it)'] : [];
            const downloaded = new Set<number>();
            const steps = plan.doNow.flatMap(d => {
              const dl = d.downloadFirst.filter(m => !downloaded.has(m.round));
              dl.forEach(m => downloaded.add(m.round));
              return [
                ...dl.map(m => `download_keysetup_message(messageType=${m.messageType}, output=<a workdir file name>) for the other party's ${label(m)}, if you do not have it yet`),
                `contribute ${label(d.round)} via the matching keysetup verb, then publish_keysetup_message(round=${d.round.round}, messageType=${d.round.messageType})`,
              ];
            });
            return ok({
              ...base,
              stage: 'keysetup',
              keysetup: keysetupInfo,
              summary: (plan.doNow.length === 1
                ? `Your turn: ${label(plan.doNow[0].round)}. Contribute it, then publish it for the other party.`
                : `You can do ${plan.doNow.length} keysetup rounds now: ${plan.doNow.map(d => label(d.round)).join(', ')}. Do them in order, publishing each.`)
                + (waitingNote ? ` After that: ${waitingNote}` : ''),
              nextActions: [...signingStep, ...steps, 'then call next_step again'],
            });
          }

          // Nothing this side can do. Name exactly what the other party has to publish.
          const theirOwed = (ks.roundManifest || []).filter((e: RoundEntry) =>
            (e.expectedParty === 'both' || e.expectedParty === (myKeysetupRole === 'lead' ? 'main' : 'lead')) && !peerContribs.includes(e.round));
          const blockedOn = plan.waiting
            ? plan.waiting.needsFromPeer
            : theirOwed;
          const blockedText = blockedOn.length > 0 ? blockedOn.map(label).join(' and ') : 'their remaining rounds';
          return ok({ ...base, stage: 'keysetup-wait', keysetup: keysetupInfo, summary: `BLOCKED on the other party: ${waitingNote || `you have published all your rounds, and they still owe ${blockedText}.`} Nothing on this side can progress until they publish it, and polling alone will never unblock it. TELL THE USER to ask the other party to run their side now, naming ${blockedText}.`, nextActions: [`TELL THE USER to ask the other party to publish ${blockedText}`, 'download_keysetup_message for it once it has landed', 'then call next_step again'] });
        }

        // A solo (internal) grant is created with keysetupState already 'complete' while
        // holding NO keys, so the two-party gate above never fires and the caller was routed
        // straight to 'provide-inputs' - told to encrypt under a joint key that does not
        // exist. The soloWarning said the opposite in the same response, leaving the agent to
        // reconcile a contradiction against its own tool. Settle it from live state instead:
        // if no final keys are registered, this IS the keysetup stage, whatever state claims.
        if (isSolo) {
          let soloKs: any = null;
          try {
            soloKs = await api.get('/api/fhe-permissions/' + p.permissionId + '/keysetup');
          } catch { soloKs = null; }
          const finalSubs = (soloKs && soloKs.finalKeySubmissions) || {};
          if (Object.keys(finalSubs).length === 0) {
            return ok({
              ...base,
              stage: 'keysetup',
              summary: 'SOLO SELF-TEST: no final keys are registered for this permission yet, even though keysetup reports complete. You hold BOTH sides, so nothing is blocked on anyone else - build and register the keys yourself before encrypting. Follow SOLO SELF-TEST in the server instructions.',
              nextActions: [
                'signing_keygen, then register_signing_key for the crypto context',
                "keysetup_contribute role 'lead', then role 'main' with peerShare - keep BOTH secrets",
                'relin_contribute rounds 1 and 2, then relin_combine for the final relin key (plus sum_/rotation_ verbs only if requiredEvalKeys lists them)',
                'publish_final_keys with the JOINT public key and the FINAL relin key',
                'then call next_step again',
              ],
            });
          }
        }

        // ---- permission is active: fetch def inputs + declared datasets ----
        const v = perm.functionVersion || '1.0.0';
        let def: any;
        try { def = await api.get(`/api/functions/${perm.fheFunction}/${v}/definition`); }
        catch (e) { return fail(`could not load function definition for ${perm.fheFunction} ${v}: ${(e as Error).message}`); }
        const inputs: Array<{ name: string; role: string; layout?: string; schema?: string; encoding?: string; encodingRecipe?: unknown }> = def.inputs || [];

        // Rotation state lives on the keysetup document, not the permission, and nothing
        // else in the MCP surfaced it - an agent that had submitted all three rounds had
        // no way to confirm the platform accepted them.
        let ksRotation: unknown = null;
        let ksDoc: any = null;
        let rotationManifest: ManifestEntry[] = [];
        try {
          ksDoc = await api.get(`/api/fhe-permissions/${p.permissionId}/keysetup`);
          ksRotation = ksDoc?.pendingRotationKeySetup ?? null;
          rotationManifest = (ksDoc?.roundManifest as ManifestEntry[]) || [];
        } catch { ksRotation = null; }

        // Rotation guidance, built once and used twice: as its own stage below, and as a
        // heads-up while this party still has inputs to provide. Each round belongs to a
        // KEYSETUP role, so the guidance does too: only a solo self-test builds both
        // contributions and publishes all three rounds. The plan is the one
        // publish_rotation_key follows (lib/rotation-plan.ts).
        const rotationGuide = async (): Promise<null | { blocked: boolean; summary: string; nextActions: string[]; extra: Record<string, unknown> }> => {
          const rot = ksRotation as Record<string, unknown> | null | undefined;
          if (!rot || rot.status === 'complete') return null;
          const status = String(rot.status ?? 'unknown');
          const ksRole = await keysetupRole();
          // participants{} is keyed by the DATA role; contributions{} by collaboration id.
          const myCollab: string | undefined = ksDoc?.participants?.[myParty]?.collaborationId;
          const contributed = new Set<number>((myCollab && ksDoc?.contributions?.[myCollab]) || []);
          const plan = planRotation({ manifest: rotationManifest, role: ksRole, isSolo, contributed, status });
          const extra = {
            keysetupRole: isSolo ? 'both (solo self-test)' : ksRole,
            rotation: { status, indexCount: ((rot.indices as unknown[]) || []).length },
            roundsYouOwe: plan.owed.map((r) => ({ round: r.round, messageType: r.messageType })),
          };
          const why = "This function needs a ROTATION key and its setup is not complete. Do NOT trigger: it would spend a credit and fail inside the engine. Rotation keys are NOT accepted by publish_final_keys, and putting one in another key's slot is accepted by the platform but silently produces a wrong answer.";
          if (plan.next.kind === 'publish') {
            const n = plan.next;
            const who = isSolo ? 'As a solo self-test you publish all three rounds.' : `You are the keysetup ${ksRole}.`;
            return {
              blocked: false,
              extra,
              summary: `${why} ${who} Your next rotation round is ${n.round} (${n.messageType}).`,
              nextActions: [
                ...(n.messageType === 'rotation-combine' ? [] : [
                  `get_rotation_status(permissionId=${p.permissionId}) for the platform-derived indices. Use that set: it is the one the other party uses, and you may not hold the rule list at all. Do NOT read the rule file or ask for filesystem access.`,
                ]),
                howToMake(n.messageType, ksRole, isSolo),
                `publish_rotation_key(permissionId=${p.permissionId}, ${n.param}=<that file>, signingKey) for round ${n.round}`,
                'then call next_step again',
              ],
            };
          }
          if (plan.next.kind === 'wait') {
            const w = plan.next.waitingFor;
            return {
              blocked: true,
              extra,
              summary: `${why} BLOCKED on the other party: your round ${plan.next.round} (${plan.next.messageType}) needs the keysetup ${w.party}'s round ${w.round ?? '?'} (${w.messageType}) first. TELL THE USER to ask the other party to run their rotation step now; polling alone will not unblock it.`,
              nextActions: ['TELL THE USER to ask the other party to run their rotation step', 'then call next_step again'],
            };
          }
          return {
            blocked: true,
            extra,
            summary: `${why} Your rotation rounds are all in; the setup reads '${status}' because the OTHER party has not finished theirs. TELL THE USER to ask them to complete their rotation step.`,
            nextActions: ['TELL THE USER to ask the other party to complete their rotation step', `get_rotation_status(permissionId=${p.permissionId}) to confirm it reads complete`, 'then call next_step again'],
          };
        };

        let declared: Record<string, { datasetId?: string }> = {};
        try { declared = await api.get(`/api/fhe-permissions/${p.permissionId}/preferred-datasets`); }
        catch { declared = {}; }
        const isDeclared = (name: string) => !!declared?.[name]?.datasetId;

        // Solo means one company holds BOTH roles, so every input is yours. Filtering by
        // fnRole listed only dataset_a and silently hid dataset_b, which the caller must also
        // provide - the run then blocks on an input nothing ever asked them for.
        const myInputs = isSolo ? inputs : inputs.filter(i => i.role === fnRole);
        const missingMine = myInputs.filter(i => !isDeclared(i.name));
        const allDeclared = inputs.every(i => isDeclared(i.name));

        // ---- STAGE 2: provide your inputs ----
        if (missingMine.length > 0) {
          // Check the local keys FIRST, before anything is encrypted under them.
          //
          // The scripts do this automatically at exactly this point. The connector
          // cannot: verify_keys is a verb someone has to call, so unless it is named here
          // it never runs and the check exists on paper only. Named first in the list
          // because a key that is stale or missing makes every step after it wasted work.
          const keyCheck = `verify_keys(permissionId=${p.permissionId}) FIRST: confirm the public keys on this `
            + 'machine are still the ones this collaboration agreed on, and re-download any that are not. '
            + 'A key left over from an earlier index set looks identical to a current one on disk. '
            + "A permission that reuses its collaboration's keys did no key setup or finalize of its own: that "
            + "is normal, nothing is missing, and verify_keys checks the collaboration's keys for it.";
          const actions = missingMine.map(i => {
            // The itemized large-dataset result side is settled by the permission: one verb,
            // nothing to ask.
            if (i.encoding === 'plaintext-party-tag') {
              return `input '${i.name}': send_result_side(permissionId=${p.permissionId}). It works the side out from the permission; ask the user nothing.`;
            }
            const bundle = i.layout === 'encrypted-bundle' && i.encodingRecipe;
            // upload takes inputName: naming it here is what stops the dataset being
            // offered for every other input later, on both sides.
            const steps = bundle
              ? `encode_recipe -> encrypt -> upload(inputName='${i.name}') -> declare_input_dataset`
              : `encrypt (or upload as-is if plaintext) -> upload(inputName='${i.name}') -> declare_input_dataset`;
            const limit = statedValueLimit(i);
            const notice = limit === null ? ''
              : ` BEFORE the user chooses the file, TELL THE USER: "${statedLimitSentence(limit)}" Do not read or count the file for it.`;
            return `input '${i.name}' (layout ${i.layout || 'n/a'}): ${steps}${notice}`;
          });
          // Hash-matched inputs need one question answered before anything is encrypted,
          // and the encoding is the only place it is visible. Asked afterwards it is too
          // late in the worst way: the run completes and reports no matches, because
          // every row was hashed with fields the other side does not hold.
          // `schema`, NOT `encoding`. They are different fields with different vocabularies:
          // the overlap family is encoding 'integer-packed' and schema 'indicator-hash'.
          // Comparing a schema name against an encoding name matches nothing, so the
          // question would never be raised.
          const hashed = myInputs.some(i => i.schema === 'indicator-hash' || i.schema === 'signature-table');
          if (hashed) {
            actions.push(
              "BEFORE encrypting, ASK THE USER which columns of each file identify a record: the whole line "
              + "('all', the default), or specific columns like '1,3'. Pass the answer to encrypt as `columns`. "
              + 'Both sides must hash the SAME FIELDS in the SAME ORDER; a file carrying extra fields the '
              + 'other party does not hold will match nothing, and the run will report that as no overlap. '
              + 'Do not read the file to decide, and do not ask for its contents.',
            );
          }
          // A large-dataset input is encoded to the permission's dataset size, which both sides share.
          if (myInputs.some(i => i.schema === 'signature-table')) {
            actions.push(`Large-dataset input: pass datasetSize="${confirmedSize}" (this permission's dataset size) `
              + 'to encrypt, with reportOutput set, and pass that report to upload as encodingReport.');
          }
          // The rotation rounds do not wait for this party's inputs, so say so here rather
          // than only after every input is in.
          const rg = await rotationGuide();
          if (rg && !rg.blocked) {
            actions.push(`ALSO, independent of your inputs: ${rg.summary} Steps: ${rg.nextActions.slice(0, -1).join(' -> ')}`);
          }
          return ok({ ...base, stage: 'provide-inputs', summary: `Provide your ${missingMine.length} undeclared input(s). Get the signed def first with get_function_definition(saveAs) if you have not.`, yourUndeclaredInputs: missingMine.map(i => i.name), nextActions: [keyCheck, ...actions] });
        }

        // ---- your inputs are in; look at executions ----
        let execs: any[] = [];
        try { const r = await api.get(`/api/fhe-permissions/${p.permissionId}/executions`); execs = r.executions || r || []; }
        catch { execs = []; }
        const byState = (s: string) => execs.find(e => e.state === s);
        const released = byState('released');
        const awaitingRelease = byState('awaiting-release');
        const inFlight = inFlightRun(execs);
        const soloResult = soloResultRun(execs, isSolo);

        // ---- STAGE 4: decrypt / release ----
        // Which resolver applies depends on what a slot MEANS in this function's
        // output, which the agent cannot infer from the verb names. Say it here.
        const pairList = /cross-match/.test(String(base.function ?? ''));
        const largeItemized = String(base.function ?? '') === 'joint-record-overlap-large-itemized';
        const resolveHint = pairList
          ? 'resolve_rules(plaintext, rulePairs, output) to turn the slots into the rule rows that fired. NOT resolve_matches: that one re-hashes your own records, which is the wrong question here and fails outright.'
          : largeItemized
            ? `resolve_matches(plaintext, csv, functionDef, inputName, output, datasetSize="${confirmedSize}") to turn the result back into your own matching records.`
            : 'resolve_matches(plaintext, csv, functionDef, inputName, output) to turn the slots back into your own matching records.';
        // The large-dataset count comes back as partial sums; decrypt_result must be told the
        // dataset size to write their total. A count names no records, so there is nothing to
        // resolve afterwards.
        const largeCount = String(base.function ?? '') === 'joint-record-overlap-large-count';
        const combineStep = largeCount
          ? `decrypt_result to combine, with datasetSize="${confirmedSize}"; the total is written to a workdir file you read from disk`
          : 'decrypt_result to combine; the plaintext is written to a workdir file you read from disk';

        // A solo self-test ends in 'succeeded' with no release step: the caller holds both
        // shares, so it makes both partials itself and combines them.
        if (soloResult) {
          return ok({ ...base, stage: 'decrypt', executionId: soloResult.id, summary: 'The self-test run has finished. There is no release step: make both partial decryptions yourself and combine them.', nextActions: [`download_result(executionId=${soloResult.id})`, 'partial_decrypt with the lead share (lead:true)', 'partial_decrypt with the main share (lead:false)', combineStep, ...(largeCount ? [] : [resolveHint])] });
        }
        if (released && amViewer) {
          // --lead is set by the KEY CEREMONY role, never by the data role. Getting it
          // wrong here does not fail: it combines two partials that do not belong
          // together and prints a plausible number.
          const leadFlag = (await keysetupRole()) === 'lead';
          return ok({ ...base, stage: 'decrypt', executionId: released.id, summary: 'The result is released and you are the viewer. Download both partials and combine.', nextActions: [`download_result(executionId=${released.id})`, `download_partial(executionId=${released.id}) for the releaser's partial`, `partial_decrypt your own share (lead:${leadFlag})`, combineStep, ...(largeCount ? [] : [resolveHint])] });
        }
        if (awaitingRelease && !amViewer) {
          // Same rule as the viewer's decrypt step: lead comes from the KEY CEREMONY role,
          // never from the data role. A wrong flag does not fail; it uploads a partial that
          // does not match, and the viewer combines it into a plausible wrong answer.
          const leadFlag = (await keysetupRole()) === 'lead';
          return ok({ ...base, stage: 'release', executionId: awaitingRelease.id, summary: 'An execution is awaiting release and you are the releaser. Download the result, then release your partial so the viewer can combine.', nextActions: [`download_result(executionId=${awaitingRelease.id}, output=<a workdir file name>)`, `release(executionId=${awaitingRelease.id}, resultCiphertext=<the file download_result wrote>, secretKey=<your secret share>, signingKey=<your signing secret>, contextSpec=<this collaboration's crypto context>, lead=${leadFlag})`] });
        }
        if (awaitingRelease && amViewer) {
          return ok({ ...base, stage: 'decrypt-wait', executionId: awaitingRelease.id, summary: 'BLOCKED on the releaser: they must upload their partial decryption before you can combine and see the answer. TELL THE USER to ask the other party to run their release step; polling alone will not unblock it.', nextActions: ['TELL THE USER to ask the other party to release', 'then call next_step again'] });
        }
        if (released && !amViewer) {
          return ok({ ...base, stage: 'done', executionId: released.id, summary: 'Released. The other party is the viewer; nothing left on your side for this execution.', nextActions: [] });
        }
        if (inFlight) {
          return ok({ ...base, stage: 'running', executionId: inFlight.id, summary: `Execution ${inFlight.id} is in state '${inFlight.state}'. Poll until it releases.`, nextActions: [`get_execution_status(executionId=${inFlight.id})`, 'then call next_step again'] });
        }

        // ---- STAGE 3: ready to run (no pending execution) ----
        // Rotation comes BEFORE waiting on the peer's inputs. Its rounds open as soon as the
        // rule-list input is declared (the platform derives the index set from that file, then
        // grows the manifest), whether or not the other party has declared everything else.
        // Reporting 'await-peer-inputs' first would leave both sides waiting while rotation,
        // which either of them could be doing, sat untouched. Until it reads 'complete' an
        // execution spends a credit and fails inside the engine, so it also comes before 'run'.
        {
          const rg = await rotationGuide();
          if (rg) {
            return ok({ ...base, stage: rg.blocked ? 'rotation-keysetup-wait' : 'rotation-keysetup', ...rg.extra, summary: rg.summary, nextActions: rg.nextActions });
          }
        }
        // Solo callers never reach here with undeclared inputs (myInputs covers both roles
        // above), and there is no peer to be blocked on regardless.
        if (!allDeclared && !isSolo) {
          return ok({ ...base, stage: 'await-peer-inputs', summary: 'Your inputs are declared. BLOCKED on the other party to declare theirs before an execution can run. TELL THE USER to ask them to upload and declare their input; polling alone will not unblock it.', nextActions: ['TELL THE USER to ask the other party to declare their inputs', 'then call next_step again'] });
        }

        if (role === 'dataConsumer') {
          if ((perm.remainingExecutions ?? 1) <= 0) {
            return ok({ ...base, stage: 'exhausted', summary: 'All inputs are declared but this permission has no remaining executions.', nextActions: ['request more executions from the data owner (add_executions on their side)'] });
          }
          return ok({ ...base, stage: 'run', remainingExecutions: perm.remainingExecutions, summary: 'All inputs are declared. You are the consumer; trigger the execution.', nextActions: ['trigger_execution'] });
        }
        if (isSolo) {
          // There is no consumer to ask: the caller holds both roles. Telling a solo tester to
          // go and chase a counterparty is advice for a person who does not exist.
          return ok({ ...base, stage: 'run', remainingExecutions: perm.remainingExecutions, summary: 'All inputs are declared. This is a solo self-test, so you are the consumer as well - trigger the execution yourself. There is nobody to wait for.', nextActions: ['trigger_execution'] });
        }
        return ok({ ...base, stage: 'await-trigger', summary: 'All inputs are declared. You are the data owner. BLOCKED on the consumer to trigger the execution; you then release or they view, per resultVisibility. TELL THE USER to ask the consumer to run it; polling alone will not unblock it.', nextActions: ['TELL THE USER to ask the consumer to trigger the execution', 'then call next_step again'] });
      } catch (e) {
        return fail(e instanceof Error ? e.message : 'next_step failed');
      }
  };

  // ok()/fail() wrap the answer as MCP text; the wait loop needs the object back.
  const nextStepResult = async (permissionId: string): Promise<StepResult> => {
    const r = await computeNextStep({ permissionId });
    try { return withWaitHint(withLocalTransfers(JSON.parse(r.content[0].text) as StepResult, permissionId), permissionId); }
    catch { return { ok: false, error: 'next_step returned an unreadable answer' }; }
  };

  // The platform cannot see a transfer that is still moving between it and this machine: a
  // share it already holds may still be arriving here, or one being sent may not have landed
  // yet. So this process's running and failed transfers for the permission are added, with
  // the first next action saying what to do about them, and a timeout is never read as
  // missing data.
  //
  // A failure is listed only while it can still matter: not once a later transfer of the same
  // message succeeded (lib/transfers.ts), not after FAILED_TRANSFER_LISTED_MS, and a failed
  // keysetup transfer not once the platform has moved past keysetup. Otherwise it would keep
  // telling the agent to redo work that is already done.
  const withLocalTransfers = (r: StepResult, permissionId: string): StepResult => {
    if (r.ok === false) return r;
    const inKeysetup = KEYSETUP_STAGES.has(String(r.stage));
    const active = transfers
      .list({ permissionId, states: ['running', 'failed'], failedWithinMs: FAILED_TRANSFER_LISTED_MS })
      .filter((t) => t.state === 'running' || inKeysetup || !KEYSETUP_VERBS.has(t.verb));
    if (active.length === 0) return r;
    const first = active.map((t) => t.state === 'running'
      ? `A transfer is running (${transferLabel(t)}, ${progressText(t)}): call transfer_status(transferId=${t.id}); do not start it again.`
      : `A transfer failed (${transferLabel(t)}): ${(t.error ?? 'no reason given').replace(/\.?\s*$/, '.')} Call ${t.verb} again to restart it.`);
    const actions = Array.isArray(r.nextActions) ? r.nextActions as unknown[] : [];
    return { ...r, transfers: active.map((t) => transferView(t)), nextActions: [...first, ...actions] };
  };

  server.tool(
    'next_step',
    "Navigate the multi-party FHE flow: given a permissionId, read live platform state and report your current stage (discover/keysetup/provide-inputs/run/decrypt) and the exact next verb(s) to call. Read-only and blind; the platform still enforces every action independently. Call this whenever you are unsure what to do next.",
    {
      permissionId: z.string().describe('Permission id to evaluate'),
    },
    async (p) => {
      const r = await nextStepResult(p.permissionId);
      return r.ok === false ? fail(String(r.error ?? 'next_step failed')) : ok(r);
    },
  );

  server.tool(
    'wait_for_partner',
    'Wait, without a person relaying, for the other party (or the platform) to act. Checks the platform every 15 seconds and returns as soon as '
      + 'this side can act again: the partner\'s message has landed, the stage has changed, or a result is ready. Gives up after about 45 seconds '
      + 'with stillWaiting: true; then call it again. Returns the same answer as next_step, plus how long it waited. Read-only and blind. '
      + 'Use it in any waiting stage instead of asking the user to tell you when the partner has acted; still tell the user once what the partner '
      + 'has to do, so they can ask them.',
    {
      permissionId: z.string().describe('Permission id to wait on'),
      maxSeconds: z.number().int().min(15).max(110).optional().describe('How long to wait before returning stillWaiting (default 45)'),
    },
    async (p) => {
      const outcome = await waitForChange({
        check: () => nextStepResult(p.permissionId),
        maxMs: (p.maxSeconds ?? 45) * 1000,
      });
      if (outcome.result.ok === false) return fail(String(outcome.result.error ?? 'wait_for_partner failed'));
      const { ok: _ok, ...step } = outcome.result;
      return ok({
        ...step,
        waitedSeconds: Math.round(outcome.waitedMs / 1000),
        changed: outcome.changed,
        stillWaiting: outcome.stillWaiting,
        ...(outcome.stillWaiting ? { note: 'Nothing has changed yet. Call wait_for_partner again to keep waiting.' } : {}),
      });
    },
  );
}
