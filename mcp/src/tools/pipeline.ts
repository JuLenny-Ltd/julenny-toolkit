// Platform-exchange pipeline MCP verbs — the API half of the agent pipeline,
// plus the gated `release`. Family 1 (platform API) + a release verb that
// composes family 2 (local crypto) with a family 1 upload.
//
// These verbs move CIPHERTEXT and ENCRYPTED key material only:
//   - upload                  encrypted dataset bytes -> /api/fhe-data-upload
//   - download_result         the result CIPHERTEXT (still encrypted) -> workdir
//   - publish_keysetup_message  a signed key-exchange envelope (+ payload) via
//                               the signed-URL flow -> /keysetup/messages
//   - publish_final_keys        the signed final-keys envelope (+ blobs) via the
//                               signed-URL flow -> /keysetup/final-keys
//   - release              partial-decrypt + sign + upload the partial. This is
//                          the one verb that exposes the result to the other
//                          party, but it is deliberately NOT host-gated: the
//                          toolkit is meant to be driven unattended by an agent,
//                          and a forced prompt would break that. The grant is the
//                          control, and the platform enforces it. See the note at
//                          the implementation.
//
// Built to the same contract as toolkit.ts:
//   - every path param goes through resolveInWorkdir (workdir-confined names)
//   - bodies wrapped in try/catch -> fail(...)
//   - returns references + status only; NEVER plaintext, secret bytes, or the
//     API key, in results, errors, or logs. download_result returns a path,
//     never contents.
//   - argv arrays for all CLI calls (via runCli); never a shell string.
//
// Request shapes mirror scripts/_core (the scripts that make these exact
// calls): main/04-encrypt.sh (data upload), lib.sh request_upload_url /
// wrap_and_upload (keysetup messages), lead/03-finalize-keysetup.sh (final
// keys), lib.sh releaser_flow (release: partial-decrypt + sign + multipart
// POST with x-jl-signature = 128-hex Ed25519 over the raw partial bytes).
//
// NOTE on MCP key scope: `upload` and `release` WRITE to the platform, so they
// need a read-write MCP key. The default MCP key is read-only and the backend
// will 403 these calls; this is enforced server-side, not here.

import { McpServer } from '@modelcontextprotocol/sdk/server/mcp.js';
import { z } from 'zod';
import { readFile, writeFile, stat, unlink } from 'node:fs/promises';
import { createHash, randomBytes } from 'node:crypto';
import { JulennyApiClient } from '../api-client.js';
import { runCli } from './lib/cli.js';
import { resolveInWorkdir } from './lib/paths.js';
import { promotePendingColumns } from './lib/columns.js';
import { runRecipe, verifyFunctionDefSignature } from './lib/recipe.js';
import { verifySummary, type VerifyResult } from './lib/verify-summary.js';
import {
  ROTATION_ORDER, rotationRounds, planRotation, howToMake,
  type KeysetupRole, type ManifestEntry, type RotationParam,
} from './lib/rotation-plan.js';
import {
  transfers, replyForTransfer, transferView, transferWaitMs, waitForTransfer, runningSummary,
  downloadToFile, sha256OfFile, sha256HexOrUndefined, byteCountOrUndefined,
  TransferIntegrityError, type ProgressSink, type TransferControl,
} from './lib/transfers.js';

const ok = (obj: Record<string, unknown>) => ({
  content: [{ type: 'text' as const, text: JSON.stringify({ ok: true, ...obj }, null, 2) }],
});
const fail = (error: string, extra: Record<string, unknown> = {}) => ({
  content: [{ type: 'text' as const, text: JSON.stringify({ ok: false, error, ...extra }, null, 2) }],
  isError: true,
});

/** A byte count the way a person reads it: 940 MB, 1.5 GB (decimal units). */
const plainSize = (bytes: number) => bytes >= 1e9
  ? `${(bytes / 1e9).toFixed(1)} GB`
  : `${Math.max(1, Math.round(bytes / 1e6))} MB`;

export function registerPipelineTools(server: McpServer, api: JulennyApiClient) {
  // ---- register_signing_key (keysetup prerequisite) ----
  // Mirrors _core/00-init's POST /api/companies/me/fhe-public-keys. Registers
  // THIS company's Ed25519 signing PUBLIC key with the platform for a crypto
  // context, so the platform can verify the signed keysetup envelopes. Must run
  // once per crypto context before publish_keysetup_message. Sends only the hex
  // public key; the signing secret never leaves the workdir.
  server.tool(
    'register_signing_key',
    "Register this company's Ed25519 signing PUBLIC key with the platform for a crypto context (POST /api/companies/me/fhe-public-keys). Required once per crypto context before publishing keysetup messages, otherwise the platform rejects them with 'No signing key registered for this crypto context'. Reads the public key from the workdir and sends only its hex; the signing secret is never read or sent.",
    {
      cryptoContextSpec: z.string().describe('Crypto context spec (e.g. ckks-tree-v1)'),
      signingPublicKey: z.string().describe('Workdir-relative Ed25519 signing PUBLIC key file name (32 raw bytes)'),
    },
    async (p) => {
      try {
        const pub = await readFile(resolveInWorkdir(p.signingPublicKey));
        if (pub.length !== 32) return fail(`signing public key must be 32 bytes, got ${pub.length}`);
        const signingPublicKeyHex = pub.toString('hex');
        const data = await api.post('/api/companies/me/fhe-public-keys', {
          cryptoContextSpec: p.cryptoContextSpec,
          signingPublicKeyHex,
        });
        return ok({ registered: true, cryptoContextSpec: p.cryptoContextSpec, response: data });
      } catch (e) {
        return fail(`register_signing_key failed: ${(e as Error).message}`);
      }
    },
  );

  // ---- encode_recipe (cleartext bundle prep for encrypted-bundle inputs) ----
  // Mirrors scripts/_core/recipe/recipe-encode.mjs: verify the def's registry
  // signature (fail-closed), then run the named input's encodingRecipe over a
  // cleartext JSON source into the toolkit's generic bundle-input. The agent then
  // passes that bundle-input to `encrypt`. Pure cleartext data-structuring, no keys.
  server.tool(
    'encode_recipe',
    "Run a function-def input's encodingRecipe over a cleartext JSON source into the toolkit bundle-input (for encrypted-bundle layout inputs, e.g. decision-tree model/features). Verifies the def's registry signature first (fail-closed). Returns the bundle-input path + vector count.",
    {
      functionDef: z.string().describe('Workdir-relative signed function-def JSON file'),
      inputName: z.string().describe('Input name whose encodingRecipe to run (e.g. model, features)'),
      source: z.string().describe('Workdir-relative cleartext JSON source file the recipe maps over'),
      output: z.string().describe('Workdir-relative output bundle-input JSON file name'),
    },
    async (p) => {
      try {
        const def = JSON.parse(await readFile(resolveInWorkdir(p.functionDef), 'utf8'));
        if (!verifyFunctionDefSignature(def)) {
          return fail('function-definition signature verification FAILED; refusing to run the encodingRecipe');
        }
        const input = (def.inputs || []).find((i: any) => i?.name === p.inputName);
        if (!input) return fail(`function-def has no input named '${p.inputName}'`);
        const recipe = input.encodingRecipe;
        if (!recipe) return fail(`input '${p.inputName}' has no encodingRecipe`);
        const source = JSON.parse(await readFile(resolveInWorkdir(p.source), 'utf8'));
        const bundle = runRecipe(recipe, source);
        const out = resolveInWorkdir(p.output);
        await writeFile(out, JSON.stringify(bundle, null, 2) + '\n');
        return ok({ output: out, vectors: bundle.vectors.length, header: bundle.header });
      } catch (e) {
        return fail(e instanceof Error ? e.message : 'encode_recipe failed');
      }
    },
  );

  // ---- declare_input_dataset (preferred-datasets mapping) ----
  // Mirrors main/04-encrypt.sh's PUT /preferred-datasets/{inputName}. The execution
  // trigger requires EVERY function-def input to have a declared dataset pick by its
  // owning party first; uploading the dataset is not enough. Non-secret metadata only.
  server.tool(
    'declare_input_dataset',
    'Declare which uploaded dataset to use for a function-def input on a permission (PUT /fhe-permissions/{id}/preferred-datasets/{inputName}). Required before triggering: each party must declare its own inputs. Returns the mapping.',
    {
      permissionId: z.string().describe('Permission id'),
      inputName: z.string().describe('Function-def input name (e.g. features, model)'),
      datasetId: z.string().describe('Uploaded dataset id to bind to this input'),
    },
    async (p) => {
      try {
        const data = await api.put(
          `/api/fhe-permissions/${p.permissionId}/preferred-datasets/${p.inputName}`,
          { datasetId: p.datasetId },
        );
        return ok({ inputName: p.inputName, datasetId: p.datasetId, response: data });
      } catch (e) {
        return fail(e instanceof Error ? e.message : 'declare_input_dataset failed');
      }
    },
  );

  // ---- send_result_side (large-dataset itemized: whose layout the result comes back in) ----
  // The itemized function takes a one-letter plaintext input (encoding plaintext-party-tag):
  // A or B, the side whose table the result is returned in, which is the side that sees the
  // result. The permission already settles that, so nobody is asked: this works the letter out,
  // writes it, uploads it and declares it. The agent cannot make the file itself, so without this
  // verb the connector would have no way through the function.
  server.tool(
    'send_result_side',
    "Joint Record Overlap for Large Datasets (Itemized) only. Provides the function's result-side input: which side's layout the result comes back in. "
      + "Call it whenever next_step names it: on the side that owns that input, and in a solo self-test, where you own every input. "
      + "It is worked out from the permission's 'who sees the result', so there is nothing to choose or ask.",
    {
      permissionId: z.string().describe('Permission id'),
    },
    async (p) => {
      try {
        const perm = await api.get(`/api/fhe-permissions/${p.permissionId}`) as {
          fheFunction?: string; functionVersion?: string; projectId?: string; resultVisibility?: string;
        };
        const def = await api.get(`/api/functions/${perm.fheFunction}/${perm.functionVersion}/definition`) as {
          inputs?: Array<{ name?: string; role?: string; schema?: string; encoding?: string }>;
        };
        const tagInput = (def.inputs ?? []).find(i => i.encoding === 'plaintext-party-tag');
        if (!tagInput?.name) return fail(`'${perm.fheFunction}' has no result-side input.`);
        // The first record input is side A, the second side B; the viewer's role picks one.
        const viewerRole = perm.resultVisibility === 'dataOwner' ? 'dataOwner' : 'queryAnalyst';
        const records = (def.inputs ?? []).filter(i => i.schema === 'signature-table');
        const idx = records.findIndex(i => i.role === viewerRole);
        if (idx !== 0 && idx !== 1) return fail('Cannot tell which side sees the result of this permission.');
        const side = idx === 0 ? 'A' : 'B';

        const file = `viewer-side-${side}.txt`;
        await writeFile(resolveInWorkdir(file), `${side}\n`);
        const form = new FormData();
        form.append('file', new Blob([`${side}\n`]), file);
        form.append('name', `${tagInput.name} side ${side}`);
        form.append('permissionId', p.permissionId);
        if (perm.projectId) form.append('projectId', perm.projectId);
        form.append('inputName', tagInput.name);
        form.append('kind', 'plaintext');
        const up = await api.postMultipart('/api/fhe-data-upload', form) as Record<string, unknown>;
        if (!up.datasetId) return fail('upload succeeded but no datasetId returned');
        await api.put(`/api/fhe-permissions/${p.permissionId}/preferred-datasets/${tagInput.name}`,
          { datasetId: up.datasetId });
        return ok({ inputName: tagInput.name, side, datasetId: up.datasetId, declared: true });
      } catch (e) {
        return fail(e instanceof Error ? e.message : 'send_result_side failed');
      }
    },
  );

  // ---- fetch_joint_public_key (reused keysetup / consumer side) ----
  // A party that REUSES an existing collaboration's joint key (it did not run this
  // keysetup itself - e.g. the MCP as consumer on a collab set up elsewhere) still
  // needs the joint PUBLIC key to encrypt its inputs. Mirrors lead/04-encrypt's
  // fetch: resolve the permission's jointKeyId, then GET the public-key bytes. The
  // joint public key is NOT secret; this is a plain read to a workdir file.
  server.tool(
    'fetch_joint_public_key',
    "Fetch the collaboration's joint PUBLIC key for a permission into a workdir file, so you can encrypt inputs under it without having run this keysetup yourself (reused keysetup, or the consumer side). Returns the file path; the key is public, never secret. ONLY WORKS AFTER KEYSETUP IS COMPLETE. During keysetup the joint public key has not been published yet: it IS the CONSUMER's round-1 'pk-share', so get it with download_keysetup_message(messageType='pk-share') and pass that file wherever a jointPk is wanted. Do not call this verb mid-ceremony.",
    {
      permissionId: z.string().describe('Permission id whose joint key to fetch'),
      output: z.string().describe('Workdir-relative output file for the joint public key'),
      jointKeyId: z.string().optional().describe('Explicit joint key id; only needed if auto-resolution fails'),
    },
    async (p) => {
      try {
        // The MCP may be the owner OR the consumer for a permission, and the
        // role-scoped list differs (api-key default view is owner-scoped), so
        // check both the received and granted views to find this permission.
        let jointKeyId = p.jointKeyId as string | undefined;
        if (!jointKeyId) {
          for (const q of ['view=received', 'view=granted']) {
            const list = await api.get(`/api/fhe-permissions?${q}&status=active`) as Record<string, unknown>;
            const perms = (list.permissions as Array<Record<string, unknown>>) || [];
            const perm = perms.find((x) => x.id === p.permissionId);
            if (perm?.jointKeyId) { jointKeyId = perm.jointKeyId as string; break; }
          }
        }
        if (!jointKeyId) return fail(`could not resolve jointKeyId for permission ${p.permissionId}. If keysetup is still running this is EXPECTED: the joint public key is not published until finalization. Mid-ceremony the joint public key IS the consumer's round-1 'pk-share' - call download_keysetup_message(messageType='pk-share') and use that file as jointPk. Only pass jointKeyId explicitly if keysetup really is complete and auto-resolution failed.`);
        let bytes: Uint8Array | null = null;
        try {
          bytes = await api.getBytes(`/api/fhe-joint-keys/${jointKeyId}/public-key`);
        } catch (err) {
          // "Joint public key not yet available" is a 404 until finalization. Agents call
          // this verb mid-ceremony, because its name is the obvious answer to "where do I
          // get the joint public key". Point at the real source instead of repeating 404.
          const msg = err instanceof Error ? err.message : String(err);
          return fail(`${msg}. If keysetup is still running this is EXPECTED: the joint public key is not published until finalization. Mid-ceremony it IS the consumer's round-1 'pk-share' - call download_keysetup_message(messageType='pk-share') and use that file as jointPk.`);
        }
        if (!bytes || bytes.length === 0) return fail('joint public key download returned no bytes');
        const out = resolveInWorkdir(p.output);
        await writeFile(out, bytes);
        return ok({ outputPath: out, jointKeyId, bytes: bytes.length });
      } catch (e) {
        return fail(e instanceof Error ? e.message : 'fetch_joint_public_key failed');
      }
    },
  );

  // ---- get_declared_datasets (read the preferred-datasets map) ----
  // The consumer needs every input's declared datasetId (its own + the peer's) to
  // assemble inputDatasetIds for estimate/trigger in the function-def input order.
  // Read-only, non-secret metadata. Mirrors GET /preferred-datasets.
  server.tool(
    'get_declared_datasets',
    'Read the declared input->dataset map for a permission (GET /fhe-permissions/{id}/preferred-datasets). Use it to assemble inputDatasetIds in function-def input order before estimate_execution / trigger_execution. Returns the map { inputName: { datasetId, declaredAt } }.',
    {
      permissionId: z.string().describe('Permission id'),
    },
    async (p) => {
      try {
        const data = await api.get(`/api/fhe-permissions/${p.permissionId}/preferred-datasets`);
        return ok({ declared: data });
      } catch (e) {
        return fail(e instanceof Error ? e.message : 'get_declared_datasets failed');
      }
    },
  );

  // ---- upload (auto: moves encrypted/opaque dataset bytes) ----
  // Mirrors lib.sh upload_plaintext_dataset: SIZE-AWARE. Files under the ~32MB
  // Cloud Run body cap go inline as a multipart POST to /api/fhe-data-upload;
  // larger files (e.g. the ~190MB decision-tree model bundle) take the signed-URL
  // flow (POST /upload-url -> PUT bytes to object storage -> POST /confirm), which
  // bypasses the cap. The bytes are ciphertext or an opaque encrypted bundle; the
  // platform treats them opaquely. Returns the new dataset id only.
  // NEEDS A READ-WRITE MCP KEY (the default read-only key will 403).
  server.tool(
    'upload',
    'Upload an encrypted dataset file to the platform (size-aware: inline multipart for small files, signed-URL object-storage flow for large ones past the ~32MB cap). '
      + 'A dataset that `encrypt` wrote in several parts is detected automatically: the parts are <file>.shard-NNNNN plus <file>.manifest.json, and this sends every part and the manifest as one dataset. '
      + 'An upload in parts can be resumed: if it fails part-way the error names the datasetId to pass back as `resumeDatasetId`, and only the parts not already in storage are sent again. '
      + "Pass `encodingReport` (the file `encrypt`'s reportOutput wrote) so the platform can quote the job. Only a short summary is sent, never a record count. "
      + 'Bytes are ciphertext; returns the dataset id, never the contents. Requires a read-write MCP key (the default read-only key will 403).',
    {
      file: z.string().describe('Workdir-relative ciphertext/bundle file name to upload. For a dataset in parts, the OUTPUT name that was passed to encrypt (the parts and manifest sit beside it).'),
      resumeDatasetId: z.string().optional().describe('Resume an interrupted upload in parts: the datasetId a previous upload returned or reported. Only the parts not already in storage are sent.'),
      name: z.string().describe('Display name for the dataset'),
      description: z.string().optional().describe('Optional dataset description'),
      permissionId: z.string().optional().describe('Permission id to scope the upload to'),
      projectId: z.string().optional().describe('Project id to scope the upload to'),
      inputName: z.string().optional().describe('The function-def input this file was encrypted for (e.g. dataset_a). Pass it whenever you know it: it tags the dataset so pickers offer it for THIS input only. A dataset with no tag is offered for EVERY input, on both sides.'),
      kind: z.string().optional().describe('Dataset kind tag (e.g. "ciphertext", "plaintext")'),
      retentionDays: z.number().int().positive().optional().describe('Retention window in days'),
      encodingReport: z.string().optional().describe("Workdir-relative file holding the encoder's JSON report (encrypt's reportOutput). Only a short summary is sent, never a record count."),
      manifest: z.string().optional().describe('Workdir-relative manifest of a dataset in parts. Defaults to <file>.manifest.json when that exists.'),
    },
    async (p) => {
      try {
        if (!p.permissionId && !p.projectId) {
          return fail('provide permissionId and/or projectId to scope the upload');
        }
        const resolved = resolveInWorkdir(p.file);

        // What the platform is told about an opaque bundle: the encoder's `platformReport`, forwarded
        // exactly as the CLI wrote it and nothing else from the report. Zero trust: it carries the
        // yes/no overflow check and the table's shape, never a record count; the rest of the
        // report (with the counts) stays on this machine. Built by the CLI, so no channel can add a
        // count by picking fields itself. Only a large-dataset (signature-table) encode has one; any
        // other encrypt's report has nothing the platform needs, so it is not sent and not an error.
        let psiEncoding: Record<string, unknown> | undefined;
        if (p.encodingReport) {
          const report = JSON.parse(await readFile(resolveInWorkdir(p.encodingReport), 'utf-8')) as Record<string, unknown>;
          if (report.schema === 'signature-table') {
            if (!report.platformReport || typeof report.platformReport !== 'object') {
              return fail('The encryption report is incomplete. Encrypt the file again.');
            }
            psiEncoding = report.platformReport as Record<string, unknown>;
          }
        }

        // A sharded encode is P files plus a manifest, and the manifest is what ties them
        // into one dataset. `encrypt --shards P` writes no <file> at all, so its absence beside a
        // manifest is the detection rather than a flag the caller has to remember to set.
        const manifestPath = p.manifest ? resolveInWorkdir(p.manifest) : `${resolved}.manifest.json`;
        const manifestExists = await stat(manifestPath).then(() => true).catch(() => false);
        if (manifestExists) {
          // AWAITED on purpose: returning the promise from inside this try would hand its
          // rejection straight to the MCP transport instead of to the fail(...) below, and the
          // agent would see a crashed tool rather than a message saying what was wrong.
          return await uploadSharded(api, { ...p, manifestPath, psiEncoding });
        }
        if (p.resumeDatasetId) {
          return fail(`resumeDatasetId only applies to an upload in parts, and ${p.file}.manifest.json is not there`);
        }

        const { size } = await stat(resolved);
        const INLINE_DATASET_THRESHOLD_BYTES = 15 * 1024 * 1024;

        if (size < INLINE_DATASET_THRESHOLD_BYTES) {
          // Small file: buffering is fine, and multipart needs the bytes in hand.
          const bytes = await readFile(resolved);
          const form = new FormData();
          form.append('file', new Blob([new Uint8Array(bytes)]), p.file);
          form.append('name', p.name);
          if (p.description) form.append('description', p.description);
          if (p.permissionId) form.append('permissionId', p.permissionId);
          if (p.projectId) form.append('projectId', p.projectId);
          // Tags the dataset with the slot it was encrypted for. The bash and PowerShell
          // clients both send it; the connector had no way to, so everything it uploaded
          // arrived untagged - and an untagged dataset is deliberately offered for every
          // input, by both dataset endpoints.
          if (p.inputName) form.append('inputName', p.inputName);
          if (p.kind) form.append('kind', p.kind);
          if (p.retentionDays !== undefined) form.append('retentionDays', String(p.retentionDays));
          if (psiEncoding) form.append('psiEncoding', JSON.stringify(psiEncoding));
          const data = await api.postMultipart('/api/fhe-data-upload', form) as Record<string, unknown>;
          if (!data.datasetId) return fail('upload succeeded but no datasetId returned');
          const columns = await promotePendingColumns(p.file, data.datasetId as string);
          return ok({ datasetId: data.datasetId, via: 'multipart', bytes: size, ...(columns ? { columns: columns.columns } : {}) });
        }

        // Large dataset: signed-URL flow (upload-url -> PUT to object storage -> confirm).
        // The file is STREAMED to object storage, never read fully into memory.
        const urlBody: Record<string, unknown> = { name: p.name };
        if (p.permissionId) urlBody.permissionId = p.permissionId;
        if (p.projectId) urlBody.projectId = p.projectId;
        const urlResp = await api.post('/api/fhe-data-upload/upload-url', urlBody) as Record<string, unknown>;
        const uploadUrl = urlResp.uploadUrl as string | undefined;
        const datasetId = urlResp.datasetId as string | undefined;
        if (!uploadUrl || !datasetId) return fail(`upload-url did not return uploadUrl/datasetId: ${JSON.stringify(urlResp)}`);
        // The link is signed for at most the storage the plan has left. Say so before sending a
        // byte: object storage refuses an oversized PUT with a bare 400, which looks like a passing
        // fault and invites retries that can never succeed.
        const maxBytes = Number(urlResp.maxBytes);
        if (Number.isFinite(maxBytes) && maxBytes > 0 && size > maxBytes) {
          return fail(`This file is ${plainSize(size)}, but your plan has only ${plainSize(maxBytes)} of storage left. `
            + 'Free up space or upgrade your plan, then upload again.');
        }
        await api.putSignedUrlFromFile(
          uploadUrl, resolved, 'application/octet-stream',
          urlResp.contentLengthRange as string | undefined,
        );
        const confirmBody: Record<string, unknown> = {
          datasetId,
          name: p.name,
          kind: p.kind || 'ciphertext',
          fileName: p.file,
          retentionDays: p.retentionDays ?? 90,
        };
        if (p.permissionId) confirmBody.permissionId = p.permissionId;
        if (p.projectId) confirmBody.projectId = p.projectId;
        if (p.inputName) confirmBody.inputName = p.inputName;
        if (psiEncoding) confirmBody.psiEncoding = psiEncoding;
        const confirmResp = await api.post('/api/fhe-data-upload/confirm', confirmBody) as Record<string, unknown>;
        const finalId = (confirmResp.datasetId as string) || datasetId;
        // Carry the column choice made at encrypt time across to the dataset id the
        // platform just assigned. resolve_matches looks it up by that id; without this
        // step the choice is stranded under a ciphertext filename nobody asks about.
        const columns = await promotePendingColumns(p.file, finalId);
        return ok({ datasetId: finalId, via: 'signed-url', bytes: size, ...(columns ? { columns: columns.columns } : {}) });
      } catch (e) {
        return fail(e instanceof Error ? e.message : 'upload failed');
      }
    },
  );

  // ---- download_result (auto: the result is still ciphertext) ----
  // Mirrors releaser_flow / viewer_flow: GET /api/executions/{id}/result -> the
  // encrypted result bytes. Writes them to a confined workdir file and returns
  // the path. The result reveals nothing without threshold decryption, so this
  // is not gated. NEVER returns the bytes.
  server.tool(
    'download_result',
    'Download an execution result (still-encrypted ciphertext) to a local workdir file. Returns the file path, never the contents.',
    {
      executionId: z.string().describe('Execution id'),
      output: z.string().describe('Workdir-relative output file name for the result ciphertext'),
    },
    async (p) => {
      try {
        const out = resolveInWorkdir(p.output);
        const bytes = await api.getBytes(`/api/executions/${p.executionId}/result`);
        if (!bytes || bytes.length === 0) return fail('result download returned no bytes');
        await writeFile(out, bytes);
        return ok({ outputPath: out, bytes: bytes.length });
      } catch (e) {
        return fail(e instanceof Error ? e.message : 'download_result failed');
      }
    },
  );

  // ---- verify_keys (are my local public keys still the agreed ones?) ----
  //
  // Local key files were trusted blindly until now. A rotation key built for an index set
  // that has since changed looks exactly like a current one on disk, and nothing compared
  // the two, so the divergence surfaced much later as a rotation round that never
  // completed. This verb makes that comparison.
  //
  // It handles ONLY public material. The FHE secret share and the signing secret are never
  // uploaded anywhere, by design, so there is nothing to compare them against and nothing
  // to re-fetch if they are lost.
  server.tool(
    'verify_keys',
    'Check the local public key files for a permission against the platform, and re-download any that are missing or out of date. '
    + 'Use it before a run on a collaboration that has been idle, after a function or its rule list changed, or whenever a run fails '
    + 'for no visible reason. Compares checksums; a key that differs is stale, not corrupt, and is replaced. '
    + 'Returns which keys were checked and what happened to each, never key bytes. '
    + 'If you saved the keys under your own file names (for example the files you passed to publish_final_keys), pass them in `files` '
    + "so those are checked; otherwise the scripts' names inside `dir` are assumed. "
    + 'It cannot check your secret share or signing key: those exist only on your machine, which is the point of them. '
    + 'Downloads run in the background: if they are not finished within about 20 seconds the reply carries a transferId instead; '
    + "then call transfer_status with it until it is done (its result is this verb's result), and do not call this verb again meanwhile (a repeat call joins the same transfer).",
    {
      permissionId: z.string().describe('Permission id'),
      files: z.object({
        joint_public_key: z.string().optional(),
        joint_relin_key: z.string().optional(),
        eval_sum_key: z.string().optional(),
        rotation: z.string().optional(),
      }).optional().describe(
        'Workdir-relative file of each key you hold under your own name, by key type. A key given here is checked (and repaired) at '
        + "that path instead of the scripts' name inside `dir`.",
      ),
      dir: z.string().optional().describe(
        "Workdir-relative folder holding the key files. Defaults to the collaboration's own "
        + "'collabs/<jointKeyId>/keys' when jointKeyId is given, otherwise 'keys'.",
      ),
      jointKeyId: z.string().optional().describe(
        'Joint key id, when the keys live in the per-collaboration folder the scripts use.',
      ),
      repair: z.boolean().optional().describe(
        'Re-download anything missing or stale (default true). Pass false to report without touching any file.',
      ),
    },
    async (p, extra) => {
      try {
        // The scripts keep keys in collabs/<jointKeyId>/keys inside the same
        // working folder. That folder is shared, so verifying the scripts'
        // files is just a matter of looking in the right place.
        const dir = p.dir ?? (p.jointKeyId ? `collabs/${p.jointKeyId}/keys` : 'keys');
        const repair = p.repair !== false;

        // Local file names, as the scripts write them. Nothing derives these from the key
        // type: 'joint_relin_key' is stored as final_relin_key.bin, and guessing would
        // report a perfectly good key as missing and then overwrite it.
        const FILE_FOR_KEY_TYPE: Record<string, string> = {
          joint_public_key: 'joint_public_key.bin',
          joint_relin_key: 'final_relin_key.bin',
          eval_sum_key: 'final_sum_key.bin',
          rotation: 'rotation-combined.bin',
        };
        const manifest = await api.get(`/api/fhe-permissions/${p.permissionId}/key-manifest`) as {
          keysetupState?: string;
          keys?: Record<string, { sha256Hex: string | null; sizeBytes: number | null; verified: string; downloadUrl?: string }>;
          rotation?: { status?: string; indices?: number[] } | null;
        };
        const entries = Object.entries(manifest.keys ?? {});
        if (entries.length === 0) {
          // Keysetup complete with no keys listed: both final keys are submitted and the
          // platform is still registering them, which takes a minute or two.
          const registering = manifest.keysetupState === 'complete';
          return ok({
            permissionId: p.permissionId,
            keysetupState: manifest.keysetupState,
            checked: 0,
            summary: registering
              ? 'Both companies have submitted their final keys, and the platform is still registering them, so there '
                + 'is nothing to check yet. This takes a minute or two: call wait_for_partner, then verify_keys again. '
                + 'Do not redo any key-setup round.'
              : 'The platform holds no final keys for this permission yet, so there is nothing to check. '
                + 'Finish keysetup first.',
          });
        }

        // Results keep the manifest's order; a key to re-download holds its place until the
        // download has run.
        const results: Array<VerifyResult | null> = [];
        const toFetch: Array<{
          index: number; keyType: string; url: string; localPath: string; fileName: string;
          checkedAt: 'given' | 'default'; wasMissing: boolean; sha256Hex: string; sizeBytes?: number;
        }> = [];
        for (const [keyType, entry] of entries) {
          // A file the caller named wins: an agent keeps keys under names of its own choosing,
          // and checking the scripts' names instead reported its real keys as missing.
          const given = (p.files as Record<string, string | undefined> | undefined)?.[keyType];
          const fileName = given ?? `${dir}/${FILE_FOR_KEY_TYPE[keyType] ?? `${keyType}.bin`}`;
          const checkedAt = given ? 'given' : 'default';
          const localPath = resolveInWorkdir(fileName);
          let localSha: string | undefined;
          try {
            localSha = await sha256OfFile(localPath);
          } catch {
            localSha = undefined;   // not on this machine
          }

          if (!entry.sha256Hex) {
            // The submitting client predates the digest. Say so rather than implying a
            // check happened: a false "verified" is worse than an honest "cannot tell".
            results.push({
              key: keyType,
              checkedAt,
              status: localSha ? 'present-unverifiable' : 'missing-unverifiable',
              note: 'The platform holds no checksum for this key, so it cannot be compared.',
            });
            continue;
          }

          if (localSha === entry.sha256Hex.toLowerCase()) {
            results.push({ key: keyType, checkedAt, status: 'ok' });
            continue;
          }

          const wasMissing = localSha === undefined;
          if (!repair || !entry.downloadUrl) {
            results.push({
              key: keyType,
              checkedAt,
              status: wasMissing ? 'missing' : 'stale',
              note: wasMissing
                ? `Not found at '${fileName}'.`
                : `The copy at '${fileName}' is not the key this collaboration agreed on.`,
            });
            continue;
          }

          toFetch.push({
            index: results.length, keyType, url: entry.downloadUrl, localPath, fileName, checkedAt, wasMissing,
            sha256Hex: entry.sha256Hex.toLowerCase(), sizeBytes: byteCountOrUndefined(entry.sizeBytes),
          });
          results.push(null);
        }

        const answer = () => {
          const final = results.filter((r): r is VerifyResult => r !== null);
          return {
            permissionId: p.permissionId,
            keysetupState: manifest.keysetupState,
            rotationIndexCount: manifest.rotation?.indices?.length ?? null,
            results: final,
            summary: verifySummary(final),
          };
        };
        if (toFetch.length === 0) return ok(answer());

        // The downloads (a sum key can be gigabytes) run as one background transfer. Each is
        // streamed to disk and checked against the manifest's checksum and size before it
        // replaces the local file, so a damaged download never takes the key's name.
        const bytesTotal = toFetch.every((f) => f.sizeBytes !== undefined)
          ? toFetch.reduce((n, f) => n + (f.sizeBytes ?? 0), 0)
          : null;
        const targets = toFetch.map((f) => f.localPath);
        const { transfer } = transfers.startOrJoin(
          `verify-keys:${p.permissionId}:${[...targets].sort().join('|')}`,
          {
            kind: 'download', verb: 'verify_keys', permissionId: p.permissionId,
            keyType: toFetch.map((f) => f.keyType).join(','), path: targets.join(', '),
            bytesTotal,
          },
          async (ctl) => {
            let doneBefore = 0;
            for (const f of toFetch) {
              let status: VerifyResult['status'];
              let note: string;
              try {
                const r = await downloadToFile({
                  url: f.url, out: f.localPath, expectedSha256: f.sha256Hex, expectedSize: f.sizeBytes,
                  onProgress: (n) => ctl.progress(doneBefore + n),
                });
                doneBefore += r.bytes;
                if (toFetch.length === 1) ctl.setSha256(r.sha256);
                if (r.alreadyPresent) {
                  // The file already held the key (it changed between the check and now):
                  // nothing was written, so do not say it was.
                  results[f.index] = { key: f.keyType, checkedAt: f.checkedAt, status: 'ok' };
                  ctl.progress(doneBefore);
                  continue;
                }
                status = f.wasMissing ? 'downloaded' : 'replaced';
                note = `Written to '${f.fileName}'.`;
              } catch (e) {
                // A download that does not match is reported per key, as before; any other
                // failure (the link, the network) fails the whole check.
                if (!(e instanceof TransferIntegrityError)) throw e;
                doneBefore += f.sizeBytes ?? 0;
                status = 'download-mismatch';
                note = 'The downloaded file does not match the expected checksum. Do not run with it; try again.';
              }
              ctl.progress(doneBefore);
              results[f.index] = { key: f.keyType, checkedAt: f.checkedAt, status, note };
            }
            return answer();
          },
        );
        return await replyForTransfer(transfer, extra as ProgressSink);
      } catch (e) {
        return fail(e instanceof Error ? e.message : 'verify_keys failed');
      }
    },
  );

  // ---- download_partial (viewer flow: the releaser's partial decryption) ----
  // Mirrors viewer_flow step 3: GET /api/executions/{id}/partial -> the peer
  // (releaser) side's partial-decryption bytes. The viewer needs BOTH partials
  // (this one + its own from partial_decrypt) to combine via decrypt_result. A
  // single partial reveals nothing, so this is not gated. NEVER returns bytes.
  server.tool(
    'download_partial',
    "Download the releaser side's partial decryption for a released execution (GET /api/executions/{id}/partial) to a local workdir file. The viewer combines this with its own partial_decrypt output via decrypt_result. Returns the file path, never the contents.",
    {
      executionId: z.string().describe('Execution id'),
      output: z.string().describe("Workdir-relative output file name for the peer's partial"),
    },
    async (p) => {
      try {
        const out = resolveInWorkdir(p.output);
        const bytes = await api.getBytes(`/api/executions/${p.executionId}/partial`);
        if (!bytes || bytes.length === 0) return fail('partial download returned no bytes');
        await writeFile(out, bytes);
        return ok({ outputPath: out, bytes: bytes.length });
      } catch (e) {
        return fail(e instanceof Error ? e.message : 'download_partial failed');
      }
    },
  );

  // ---- publish_keysetup_message (auto: encrypted key-exchange material) ----
  // Mirrors lib.sh request_upload_url + wrap_and_upload (object-storage path):
  //   1. POST /keysetup/messages/upload-url  body {round}  -> {objectKey, uploadUrl}
  //   2. PUT the raw payload bytes to the signed uploadUrl (no api key)
  //   3. POST /keysetup/messages  body = the SIGNED ENVELOPE produced by the
  //      `wrap_envelope` toolkit verb in payloadRef mode (it embeds objectKey,
  //      sizeBytes, permissionId, round, messageType + the Ed25519 signature).
  // The pipeline verb does NOT sign (signing is toolkit-owned, in wrap_envelope);
  // it just performs the upload-url -> PUT -> register glue. Pass the signed
  // envelope as `envelope` and the raw share bytes as `payload`. The
  // `wrap_envelope` call must use the objectKey this verb obtained, so this verb
  // returns the objectKey for the agent to wrap against, OR (single-call form)
  // accepts a pre-signed envelope whose objectKey it echoes.
  // Size-aware, mirroring _core/lib.sh wrap_and_upload: payloads UNDER the inline
  // threshold are signed inline (payload embedded in the envelope); payloads at or
  // ABOVE it are uploaded to object storage and signed BY REFERENCE (objectKey +
  // sizeBytes), so the registered envelope stays tiny and never exceeds the API
  // request-body limit. The verb owns the reference-mode wrap because the objectKey
  // only exists after the upload-url step (a pre-wrapped envelope can't reference it).
  const INLINE_THRESHOLD_BYTES = 15 * 1024 * 1024;

  // A payload at or above the inline threshold is sent by reference, and such a payload can
  // run to gigabytes, so its publish runs as a background transfer (lib/transfers.ts). The
  // dedupe key is the message itself: a second publish of the same round while one is
  // running joins it. A publish that has finished is not reused: if the platform lost or
  // reset the message since (a keysetup restart), only sending it again registers it.
  const publishKey = (permissionId: string, round: number, messageType: string) =>
    `publish-message:${permissionId}:${round}:${messageType}`;

  // A working file for one run of a verb. Publishes now keep running after the verb returns,
  // so two of them (two permissions, or a restart beside a run still going) can overlap: a
  // fixed name would let one overwrite the other's envelope before it is registered. The
  // file is removed once used.
  const workFile = (permissionId: string, what: string) =>
    resolveInWorkdir(`${what}-${permissionId}-${randomBytes(4).toString('hex')}.json`);
  const removeQuietly = (path: string) => unlink(path).catch(() => { /* already gone */ });

  // One keysetup message: wrap (inline or by reference), upload if large, register.
  // Shared by publish_keysetup_message and publish_rotation_key so the two cannot drift.
  // `ctl`, when given, receives the upload's progress and the payload's sha256.
  async function publishMessage(
    permissionId: string, round: number, messageType: string,
    payloadPath: string, signingPath: string, ctl?: TransferControl,
  ): Promise<{ ok: true; objectKey: string; mode: string; message?: unknown } | { ok: false; error: string }> {
    const envPath = workFile(permissionId, `ks-msg-${messageType}-${round}-envelope`);
    try {
      return await publishMessageVia(envPath, permissionId, round, messageType, payloadPath, signingPath, ctl);
    } finally {
      await removeQuietly(envPath);
    }
  }

  async function publishMessageVia(
    envPath: string, permissionId: string, round: number, messageType: string,
    payloadPath: string, signingPath: string, ctl?: TransferControl,
  ): Promise<{ ok: true; objectKey: string; mode: string; message?: unknown } | { ok: false; error: string }> {
    const size = (await stat(payloadPath)).size;
    const common = [
      '--secret-key', signingPath,
      '--output', envPath,
      '--permission-id', permissionId,
      '--round', String(round),
      '--message-type', messageType,
    ];
    let objectKey = 'inline';
    let mode = 'inline';
    if (size < INLINE_THRESHOLD_BYTES) {
      const r = await runCli(['crypto', 'wrap-envelope', '--payload', payloadPath, ...common]);
      if (!r.ok) return { ok: false, error: `wrap-envelope (inline) failed: ${r.error ?? 'unknown error'}` };
    } else {
      mode = 'objectStorage';
      const urlResp = await api.post(
        `/api/fhe-permissions/${permissionId}/keysetup/messages/upload-url`,
        // The platform signs the link for exactly this many bytes, so it has to be told.
        { round, declaredBytes: size },
      ) as Record<string, unknown>;
      const uploadUrl = urlResp.uploadUrl as string | undefined;
      const key = urlResp.objectKey as string | undefined;
      if (!uploadUrl || !key) return { ok: false, error: 'upload-url did not return uploadUrl + objectKey' };
      objectKey = key;
      // Stream from disk. readFile pulled the whole payload into memory and
      // putSignedUrl then copied it again into a Uint8Array and a Blob, so a
      // 320MB rotation key cost about a gigabyte of churn before the first byte
      // went out. That stall, not the network, is what ran the call past the
      // client's timeout.
      // The payload is hashed from the same chunks as they go out, so the file is read once.
      const hash = createHash('sha256');
      let sent = 0;
      await api.putSignedUrlFromFile(
        uploadUrl, payloadPath, 'application/octet-stream',
        urlResp.contentLengthRange as string | undefined,
        (bytesDone, chunk) => { hash.update(chunk); sent = bytesDone; ctl?.progress(bytesDone); },
      );
      if (sent !== size) {
        return { ok: false, error: `the upload sent ${sent} of ${size} bytes; publish the message again` };
      }
      // Sign a digest of the payload too. The platform keeps it and serves it in the key
      // manifest, which is how a client later tells a stale local key from a current one.
      // Done HERE rather than in each caller so every reference-mode message carries one,
      // the combined rotation key included - that being the key most likely to go stale
      // and the hardest to detect without it.
      const sha256Hex = hash.digest('hex');
      ctl?.setSha256(sha256Hex);
      const r = await runCli([
        'crypto', 'wrap-envelope',
        '--object-key', objectKey,
        '--size-bytes', String(size),
        '--sha256', sha256Hex,
        ...common,
      ]);
      if (!r.ok) return { ok: false, error: `wrap-envelope (reference) failed: ${r.error ?? 'unknown error'}` };
    }
    const envelope = JSON.parse(await readFile(envPath, 'utf8'));
    const regResp = await api.post(
      `/api/fhe-permissions/${permissionId}/keysetup/messages`,
      envelope,
    ) as Record<string, unknown>;
    return { ok: true, objectKey, mode, message: regResp.message };
  }

  server.tool(
    'publish_keysetup_message',
    'Publish a signed keysetup key-exchange message. Size-aware: small payloads are signed inline; large payloads are uploaded to object storage and signed BY REFERENCE so the registered envelope stays small (mirrors the scripts wrap_and_upload). Encrypted key material only; returns the objectKey/status, no secrets. '
      + "A large payload is sent in the background: if it is not finished within about 20 seconds the reply carries a transferId instead; then call transfer_status with it until it is done, and do not call this verb again (a repeat call joins the same transfer).",
    {
      permissionId: z.string().describe('Permission id this message belongs to'),
      payload: z.string().describe('Workdir-relative raw share/payload file name'),
      signingKey: z.string().describe('Workdir-relative Ed25519 signing-secret file name (used to sign the envelope)'),
      round: z.number().int().positive().describe('Manifest round number'),
      messageType: z.string().describe('Keysetup message type (e.g. pk-share, relin-round1, sum-round1)'),
    },
    async (p, extra) => {
      try {
        const payloadPath = resolveInWorkdir(p.payload);
        const signingPath = resolveInWorkdir(p.signingKey);
        const answer = (r: { objectKey: string; mode: string; message?: unknown }) =>
          ({ objectKey: r.objectKey, mode: r.mode, messageType: p.messageType, message: r.message });
        const { size } = await stat(payloadPath);
        if (size < INLINE_THRESHOLD_BYTES) {
          const r = await publishMessage(p.permissionId, p.round, p.messageType, payloadPath, signingPath);
          if (!r.ok) return fail(r.error);
          return ok(answer(r));
        }
        const { transfer } = transfers.startOrJoin(
          publishKey(p.permissionId, p.round, p.messageType),
          {
            kind: 'upload', verb: 'publish_keysetup_message', permissionId: p.permissionId,
            messageType: p.messageType, path: payloadPath, bytesTotal: size,
          },
          async (ctl) => {
            const r = await publishMessage(p.permissionId, p.round, p.messageType, payloadPath, signingPath, ctl);
            if (!r.ok) throw new Error(r.error);
            return answer(r);
          },
        );
        return await replyForTransfer(transfer, extra as ProgressSink);
      } catch (e) {
        return fail(e instanceof Error ? e.message : 'publish_keysetup_message failed');
      }
    },
  );

  // ---- download_keysetup_message (peer share GET) ----
  // Mirrors lib.sh download_peer_share: GET the peer's keysetup messages, pick the
  // one matching messageType, and write its payload to a workdir file (inline
  // base64, or an object-storage signed URL). Without this the local contribute/
  // combine verbs have no way to obtain the peer share they consume. Encrypted key
  // material only; returns the path + mode, never secrets.
  server.tool(
    'download_keysetup_message',
    "Download a peer's signed keysetup message payload to a workdir file (GET /keysetup/messages?from=peer, select by messageType; handles inline base64 or an object-storage signed URL). Mirrors the scripts' download_peer_share. Returns the output path + mode, never secrets. "
      + 'A large payload is streamed to disk and checked against the checksum and size the sender signed; if the file is already there with that checksum nothing is downloaded. '
      + "If the download is not finished within about 20 seconds the reply carries a transferId instead: the peer's message IS on the platform and is still arriving. Call transfer_status with it until it is done, and do not call this verb again (a repeat call joins the same transfer).",
    {
      permissionId: z.string().describe('Permission id'),
      messageType: z.string().describe('Peer message type to fetch (e.g. pk-share, relin-round1-continue, relin-round2, sum-round1-continue)'),
      output: z.string().describe('Workdir-relative file name to write the payload to'),
    },
    async (p, extra) => {
      try {
        const data = await api.get(
          `/api/fhe-permissions/${p.permissionId}/keysetup/messages?from=peer`,
        ) as Record<string, unknown>;
        const messages = (data.messages as Array<Record<string, unknown>> | undefined) ?? [];
        const msg = messages.find((m) => m.messageType === p.messageType);
        if (!msg) return fail(`peer has not submitted a '${p.messageType}' message yet`);
        const out = resolveInWorkdir(p.output);
        const b64 = msg.payloadB64 as string | undefined;
        const url = msg.downloadUrl as string | undefined;
        // The message, not only the file name, identifies a download: two messages fetched to
        // one name must never be taken for each other, and a file still being written by
        // another download is not written over.
        const dedupeKey = `download:${p.permissionId}:${p.messageType}:${out}`;
        const busy = transfers.runningDownloadTo(out);
        if (busy && (b64 || busy.dedupeKey !== dedupeKey)) {
          return fail(
            `Another download (${busy.messageType ?? busy.verb}) is still writing '${p.output}'. `
            + `Wait for it with transfer_status(transferId=${busy.id}), or download this message to another file name.`,
          );
        }
        if (b64) {
          await writeFile(out, Buffer.from(b64, 'base64'));
          return ok({ output: out, mode: 'inline', messageType: p.messageType });
        }
        if (url) {
          // The sender signed the payload's digest and size; the platform lists both. The
          // digest is absent when the sender gave none, and then only the size is checked.
          const expectedSha256 = sha256HexOrUndefined(msg.payloadSha256Hex);
          const expectedSize = byteCountOrUndefined(msg.payloadSizeBytes);
          const { transfer } = transfers.startOrJoin(
            dedupeKey,
            {
              kind: 'download', verb: 'download_keysetup_message', permissionId: p.permissionId,
              messageType: p.messageType, path: out, bytesTotal: expectedSize ?? null,
            },
            async (ctl) => {
              const r = await downloadToFile({
                url, out, expectedSha256, expectedSize,
                onProgress: ctl.progress, onTotal: ctl.setTotal,
              });
              ctl.setTotal(r.bytes);
              ctl.progress(r.bytes);
              ctl.setSha256(r.sha256);
              return {
                output: out, mode: 'objectStorage', bytes: r.bytes, messageType: p.messageType,
                ...(r.alreadyPresent ? { alreadyPresent: true } : {}),
              };
            },
          );
          return await replyForTransfer(transfer, extra as ProgressSink);
        }
        return fail(`peer '${p.messageType}' message has neither payloadB64 nor downloadUrl`);
      } catch (e) {
        return fail(e instanceof Error ? e.message : 'download_keysetup_message failed');
      }
    },
  );

  // ---- transfer_status (the long transfers of this connector process) ----
  // The verbs that move large files answer with a transferId when the transfer outlasts their
  // short wait window; this reports it. Bytes, states and steps only (transferView is the
  // allowlist), plus the starting verb's own answer once the transfer is done.
  server.tool(
    'transfer_status',
    'Report a background transfer started by publish_keysetup_message, download_keysetup_message, publish_final_keys, publish_rotation_key or verify_keys: '
      + 'state (running, done or failed), bytes done and total, percent, the sha256 when done, the error when failed, the output file of a download, '
      + "and, when done, the starting verb's own result. With a transferId it waits up to about 20 seconds for a running transfer to finish before answering. "
      + 'Without one it lists the transfers of this connector session, optionally for one permission. '
      + 'While a transfer is running, call this again; do not call the starting verb again. A timeout is not missing data.',
    {
      transferId: z.string().optional().describe('The transferId a verb returned. Omit to list transfers.'),
      permissionId: z.string().optional().describe('When listing, only the transfers of this permission.'),
    },
    async (p, extra) => {
      try {
        if (!p.transferId) {
          const list = transfers.list({ permissionId: p.permissionId });
          const running = list.filter((t) => t.state === 'running').length;
          return ok({
            transfers: list.map((t) => transferView(t, { withResult: true })),
            summary: list.length === 0
              ? 'No transfers in this connector session. Transfers do not survive a restart of the connector; call the verb again, and a finished download is recognised by its checksum and not repeated.'
              : running > 0
                ? `${running} transfer(s) still running. Call transfer_status with a transferId until each reports done; do not start them again.`
                : 'No transfer is running.',
          });
        }
        const t = transfers.get(p.transferId);
        if (!t) {
          return fail('No transfer with that id in this connector session. Transfers do not survive a restart of the connector: '
            + 'call the verb again; a finished download is recognised by its checksum and not repeated.');
        }
        await waitForTransfer(t, transferWaitMs(), extra as ProgressSink);
        const summary = t.state === 'done'
          ? `The transfer is done. \`result\` is what ${t.verb} returns.`
          : t.state === 'failed'
            ? `The transfer failed. Call ${t.verb} again to restart it.`
            : `Still running. ${runningSummary(t)}`;
        return ok({ ...transferView(t, { withResult: true }), summary });
      } catch (e) {
        return fail(e instanceof Error ? e.message : 'transfer_status failed');
      }
    },
  );

  // ---- publish_final_keys (auto: encrypted final key blobs) ----
  // Mirrors lead/03-finalize-keysetup.sh:
  //   1. POST /keysetup/final-keys/upload-url  body {keyType, sha256Hex}
  //      -> {objectKey, uploadUrl}, or {objectKey, alreadyStored:true} when the
  //      collaboration already holds that exact key and step 2 should be skipped
  //      (one per keyType: joint_public_key, joint_relin_key, eval_sum_key)
  //   2. PUT each key blob to its signed uploadUrl (no api key)
  //   3. POST /keysetup/final-keys  body = the SIGNED ENVELOPE produced by the
  //      `wrap_final_keys_envelope` toolkit verb (it carries the keys[] array of
  //      {keyType, objectKey, sha256Hex}, permissionId, timestamp + signature).
  // The agent obtains the objectKeys from this verb's per-key upload-url step,
  // wraps the final-keys envelope against them (toolkit), then registers it here.
  // To keep this a single faithful call, pass the already-signed envelope plus
  // the blob files keyed by keyType; the verb requests an upload-url per keyType,
  // PUTs the blob, and registers the supplied envelope.
  server.tool(
    'publish_final_keys',
    'Publish the final joint keys: per keyType upload the blob to object storage (collecting objectKey + sha256), then build, SIGN, and register the final-keys envelope. The envelope must reference the objectKeys, so this verb signs it itself AFTER upload (like the scripts). Encrypted key material only; returns objectKeys + state, no secrets. '
      + 'Runs in the background: if it is not finished within about 20 seconds the reply carries a transferId instead; then call transfer_status with it until it is done (its result is this verb\'s result), and do not call this verb again (a repeat call joins the same transfer).',
    {
      permissionId: z.string().describe('Permission id'),
      signingKey: z.string().describe('Workdir-relative Ed25519 signing-secret file name (signs the final-keys envelope)'),
      keys: z.array(z.object({
        keyType: z.enum(['joint_public_key', 'joint_relin_key', 'eval_sum_key']).describe('Which final key this blob is. Rotation keys are NOT submitted here; they go through the keysetup messages endpoint.'),
        file: z.string().describe('Workdir-relative key blob file name to PUT'),
      })).min(1).describe('Final key blobs to upload, one per keyType'),
    },
    async (p, extra) => {
      try {
        const keys = await Promise.all(p.keys.map(async (k) => {
          const path = resolveInWorkdir(k.file);
          return { keyType: k.keyType, path, size: (await stat(path)).size };
        }));
        const signingPath = resolveInWorkdir(p.signingKey);
        const totalBytes = keys.reduce((n, k) => n + k.size, 0);

        // Everything after this point can take minutes for a large sum key, so it runs as one
        // background transfer: hash, ask for the link, send, then sign and register.
        const run = async (ctl: TransferControl) => {
          const uploaded: { keyType: string; objectKey: string; sha256Hex: string }[] = [];
          let doneBefore = 0;   // bytes of the keys already handled
          for (const k of keys) {
            // Hashed BEFORE asking for the link, because the platform answers that request
            // with alreadyStored when it holds this exact key. Streamed: the key can be
            // gigabytes and there is no reason to hold it whole.
            const sha256Hex = await sha256OfFile(k.path);
            // Send the digest and let the platform say whether it already holds this key.
            // These keys belong to the COLLABORATION and never change, so each new
            // permission in one collaboration would otherwise re-send identical bytes.
            // When the answer is alreadyStored there is nothing to upload and the existing
            // object is registered instead.
            const urlResp = await api.post(
              `/api/fhe-permissions/${p.permissionId}/keysetup/final-keys/upload-url`,
              // The platform signs the link for exactly this many bytes, so it has to be told.
              { keyType: k.keyType, sha256Hex, declaredBytes: k.size },
            ) as Record<string, unknown>;
            const uploadUrl = urlResp.uploadUrl as string | undefined;
            const objectKey = urlResp.objectKey as string | undefined;
            const alreadyStored = urlResp.alreadyStored === true;
            if (!objectKey) {
              throw new Error(`upload-url for ${k.keyType} did not return an objectKey`);
            }
            if (!alreadyStored) {
              if (!uploadUrl) {
                throw new Error(`upload-url for ${k.keyType} did not return uploadUrl + objectKey`);
              }
              await api.putSignedUrlFromFile(
                uploadUrl, k.path, 'application/octet-stream',
                urlResp.contentLengthRange as string | undefined,
                (bytesDone) => ctl.progress(doneBefore + bytesDone),
              );
            }
            uploaded.push({ keyType: k.keyType, objectKey, sha256Hex });
            doneBefore += k.size;
            ctl.progress(doneBefore);
            if (keys.length === 1) ctl.setSha256(sha256Hex);
          }
          // Build the to-sign, sign with the toolkit (it extracts the fields and signs
          // a canonical form, so JSON formatting here is irrelevant), then register it.
          const toSign = { keys: uploaded, permissionId: p.permissionId, timestamp: new Date().toISOString() };
          // Names of this run's own: another publish_final_keys may be running beside it.
          const toSignPath = workFile(p.permissionId, 'final-keys-to-sign');
          const signedPath = workFile(p.permissionId, 'final-keys-signed');
          let envelope: unknown;
          try {
            await writeFile(toSignPath, JSON.stringify(toSign));
            const r = await runCli(['crypto', 'wrap-final-keys-envelope',
              '--to-sign', toSignPath,
              '--secret-key', signingPath,
              '--output', signedPath]);
            if (!r.ok) throw new Error(`wrap-final-keys-envelope failed: ${r.error ?? 'unknown error'}`);
            envelope = JSON.parse(await readFile(signedPath, 'utf8'));
          } finally {
            await Promise.all([removeQuietly(toSignPath), removeQuietly(signedPath)]);
          }
          const regResp = await api.post(
            `/api/fhe-permissions/${p.permissionId}/keysetup/final-keys`,
            envelope,
          ) as Record<string, unknown>;
          const state = regResp.permissionState ?? regResp.state;
          return { objectKeys: uploaded.map((u) => ({ keyType: u.keyType, objectKey: u.objectKey })), state, message: regResp.message };
        };

        const byType = [...keys].sort((a, b) => a.keyType.localeCompare(b.keyType));
        const { transfer } = transfers.startOrJoin(
          `publish-final-keys:${p.permissionId}:${byType.map((k) => `${k.keyType}=${k.path}`).join('|')}`,
          {
            kind: 'upload', verb: 'publish_final_keys', permissionId: p.permissionId,
            keyType: keys.map((k) => k.keyType).join(','), path: keys.map((k) => k.path).join(', '),
            bytesTotal: totalBytes,
          },
          run,
        );
        return await replyForTransfer(transfer, extra as ProgressSink);
      } catch (e) {
        return fail(e instanceof Error ? e.message : 'publish_final_keys failed');
      }
    },
  );

  // ---- publish_rotation_key ----
  // Rotation keys do NOT go through publish_final_keys (its keyType enum has no slot for
  // them, by design). They are three keysetup messages instead, and each one belongs to a
  // KEYSETUP role: rotation-round1 to the lead, rotation-round1-continue to the main,
  // rotation-combine to both, and the platform refuses a round from the wrong party with a
  // 409. Publishing all three from one caller therefore only works in a solo self-test, so
  // this verb publishes only the caller's own rounds, planned in lib/rotation-plan.ts,
  // which next_step reads too.
  server.tool(
    'publish_rotation_key',
    "Publish YOUR rotation key rounds, one per call, and report what is left. Use this INSTEAD of publish_final_keys for rotation keys: publish_final_keys has no rotation slot, and a rotation key put in another slot is accepted by the platform but produces a wrong answer. "
      + "Each round belongs to a keysetup role. The LEAD publishes rotation-round1 (pass leadContribution), then, once the main's continuation is in, rotation-combine (pass combined). The MAIN publishes rotation-round1-continue (pass mainContribution), then rotation-combine (pass combined). A solo self-test holds both roles and publishes all three. "
      + "Pass the files you have; the reply names the next round, the file it needs and how to make it, or says you are waiting on the other party. Round numbers come from the permission's own manifest. "
      + 'A large round is sent in the background: if it is not finished within about 20 seconds the reply carries a transferId instead; then call transfer_status with it until it is done (its result is this verb\'s reply), and do not call this verb again for that round (a repeat call joins the same transfer).',
    {
      permissionId: z.string().describe('Permission id'),
      leadContribution: z.string().optional().describe("Workdir-relative rotation_contribute output for role 'lead'. The lead (or a solo self-test) only."),
      mainContribution: z.string().optional().describe("Workdir-relative rotation_contribute output for role 'main', chained on the lead's rotation-round1. The main (or a solo self-test) only."),
      combined: z.string().optional().describe("Workdir-relative rotation_combine output, made with the LEAD's share as shareA and the MAIN's as shareB on both machines."),
      signingKey: z.string().describe('Workdir-relative Ed25519 signing-secret file name'),
    },
    async (p, extra) => {
      try {
        const ks = await api.get(`/api/fhe-permissions/${p.permissionId}/keysetup`) as Record<string, unknown>;
        const manifest = (ks.roundManifest as ManifestEntry[]) || [];
        const rounds = rotationRounds(manifest);
        const missing = ROTATION_ORDER.filter((mt) => !rounds.some((r) => r.messageType === mt));
        if (missing.length) {
          return fail(
            `this permission's manifest has no rotation rounds (${missing.join(', ')}). Rotation rounds only appear AFTER the rule-list input is declared, because the platform derives the index set from it. Declare that input first, then call this again.`,
          );
        }

        const perm = await api.get(`/api/fhe-permissions/${p.permissionId}`) as Record<string, unknown>;
        const isSolo = perm.grantType === 'internal';
        // The KEYSETUP role decides which rounds are ours. Null on joint keys built before
        // the platform recorded it; fall back to the data role, right wherever the two agree.
        const role: KeysetupRole = ks.yourKeysetupRole === 'lead' || ks.yourKeysetupRole === 'main'
          ? ks.yourKeysetupRole
          : (perm.role === 'dataOwner' ? 'lead' : 'main');

        // Count only OUR OWN contributions. `contributions` is keyed by collaboration id,
        // and rotation-combine is per-party: BOTH sides submit their own. Flattening every
        // party's rounds into one set made a round the PEER had submitted look like ours.
        // participants{} is keyed by the DATA role: this only asks "which collaboration id is mine".
        const myParty: 'owner' | 'consumer' = perm.role === 'dataOwner' ? 'owner' : 'consumer';
        const participants = (ks.participants as Record<string, { collaborationId?: string }>) || {};
        const myCollab = participants[myParty]?.collaborationId;
        const allContribs = (ks.contributions as Record<string, number[]>) || {};
        const contributed = new Set<number>((myCollab && allContribs[myCollab]) || []);
        const status = String((ks.pendingRotationKeySetup as Record<string, unknown> | null)?.status ?? 'unknown');

        const plan = planRotation({ manifest, role, isSolo, contributed, status });
        const files: Record<RotationParam, string | undefined> = {
          leadContribution: p.leadContribution, mainContribution: p.mainContribution, combined: p.combined,
        };

        // Upload at most ONE round per call. The payloads are hundreds of megabytes each, so
        // even one can outlast the client's wait: a large round runs as a background
        // transfer, together with the status read and the summary that follow it.
        const published: Array<Record<string, unknown>> = [];
        if (plan.next.kind === 'publish') {
          const { round, messageType, param } = plan.next;
          const file = files[param];
          if (!file) {
            return fail(
              `Your next rotation round is ${round} (${messageType}), and it needs ${param}. Make it with: ${howToMake(messageType, role, isSolo)} Then call publish_rotation_key again with ${param}.`,
              { keysetupRole: isSolo ? 'both (solo self-test)' : role, nextRound: { round, messageType, param } },
            );
          }
          const payloadPath = resolveInWorkdir(file);
          const signingPath = resolveInWorkdir(p.signingKey);
          const publishRound = async (ctl?: TransferControl) => {
            const r = await publishMessage(p.permissionId, round, messageType, payloadPath, signingPath, ctl);
            if (!r.ok) throw new Error(`${messageType} (round ${round}): ${r.error}`);
            return [{ round, messageType, mode: r.mode }];
          };
          const { size } = await stat(payloadPath);
          if (size < INLINE_THRESHOLD_BYTES) {
            try {
              published.push(...await publishRound());
            } catch (e) {
              return fail((e as Error).message);
            }
            contributed.add(round);
          } else {
            const { transfer } = transfers.startOrJoin(
              publishKey(p.permissionId, round, messageType),
              {
                kind: 'upload', verb: 'publish_rotation_key', permissionId: p.permissionId,
                messageType, path: payloadPath, bytesTotal: size,
              },
              async (ctl) => {
                const done = await publishRound(ctl);
                contributed.add(round);
                return rotationReport(p.permissionId, { manifest, role, isSolo, contributed }, done);
              },
            );
            return await replyForTransfer(transfer, extra as ProgressSink);
          }
        }

        return ok(await rotationReport(p.permissionId, { manifest, role, isSolo, contributed }, published));
      } catch (e) {
        return fail(e instanceof Error ? e.message : 'publish_rotation_key failed');
      }
    },
  );

  // publish_rotation_key's answer after its upload (if any): what this side has published,
  // what is left, and what to do next. A separate function because a large round runs it in
  // the background, after the upload.
  async function rotationReport(
    permissionId: string,
    c: { manifest: ManifestEntry[]; role: KeysetupRole; isSolo: boolean; contributed: Set<number> },
    published: Array<Record<string, unknown>>,
  ): Promise<Record<string, unknown>> {
    const { manifest, role, isSolo, contributed } = c;
    // Report the gate rather than leaving the caller to guess: keysetupState reads
    // "complete" on an internal grant from the moment it is created, so it is not
    // evidence of anything here.
    const after = await api.get(`/api/fhe-permissions/${permissionId}/keysetup`) as Record<string, unknown>;
    const rot = (after.pendingRotationKeySetup as Record<string, unknown>) || {};
    const afterStatus = (rot.status as string) ?? 'unknown';
    const then = planRotation({ manifest, role, isSolo, contributed, status: afterStatus });
    const remaining = then.owed.map((r) => ({ round: r.round, messageType: r.messageType }));
    const did = published.length ? `Published round ${published[0].round} (${published[0].messageType}). ` : '';

    let summary: string;
    if (afterStatus === 'complete') {
      summary = `${did}Rotation key setup is COMPLETE. The permission can now run.`;
    } else if (then.next.kind === 'publish') {
      summary = `${did}Your next rotation round is ${then.next.round} (${then.next.messageType}). Make it with: ${howToMake(then.next.messageType, role, isSolo)} Then call publish_rotation_key again with ${then.next.param}.`;
    } else if (then.next.kind === 'wait') {
      const w = then.next.waitingFor;
      summary = `${did}BLOCKED on the other party: your round ${then.next.round} (${then.next.messageType}) needs the keysetup ${w.party}'s round ${w.round ?? '?'} (${w.messageType}) first. TELL THE USER to ask the other party to run their rotation step now; polling alone will not unblock it. Then call next_step again.`;
    } else {
      // Nothing left for this side, and not complete: the gap is the peer's. Say that
      // rather than reporting a bare success, which would stall the whole collaboration.
      summary = `${did}Nothing left to publish from this side: your rotation rounds are all in. Rotation still reports '${afterStatus}', so the OTHER party has not finished theirs. TELL THE USER to ask them to complete their rotation step. Triggering now is refused by the platform with a 409 and costs nothing, but it will not run.`;
    }

    return {
      keysetupRole: isSolo ? 'both (solo self-test)' : role,
      published,
      remaining,
      rotationStatus: afterStatus,
      completedAt: rot.completedAt ?? null,
      ready: afterStatus === 'complete',
      summary,
    };
  }

  // ---- get_rotation_status ----
  // Read-only view of the one gate nothing else exposed. Without it an agent that had
  // correctly submitted all three rounds had no way to confirm the platform accepted
  // them, and had to ask a human to read the database.
  server.tool(
    'get_rotation_status',
    "Report whether rotation key setup is complete for a permission, for functions whose requiredEvalKeys include 'rotation'. Returns the status, the platform-derived rotation indices (pass `indices` straight to rotation_contribute; both parties must use this same set), and whether it is safe to trigger. Note that keysetupState is NOT a substitute: on an internal (solo) grant it reads 'complete' from creation, before any key exists.",
    { permissionId: z.string().describe('Permission id') },
    async (p) => {
      try {
        const ks = await api.get(`/api/fhe-permissions/${p.permissionId}/keysetup`) as Record<string, unknown>;
        const rot = ks.pendingRotationKeySetup as Record<string, unknown> | null | undefined;
        if (!rot) {
          return ok({
            rotationRequired: false,
            summary: 'No rotation key setup is pending for this permission. Either the function does not need rotation keys, or the input the indices are derived from has not been declared yet.',
          });
        }
        const status = (rot.status as string) ?? 'unknown';
        const indices = (rot.indices as unknown[]) || [];
        return ok({
          rotationRequired: true,
          status,
          indexCount: indices.length,
          // The set the platform derived from the declared rule list, which is the set the
          // scripts contribute with. The keysetup lead usually does not hold the rule list
          // (the other party uploads it), so derive_rotation_indices cannot run there:
          // without this the lead had no way to make its contribution at all.
          indices: indices.join(','),
          completedAt: rot.completedAt ?? null,
          ready: status === 'complete',
          summary: status === 'complete'
            ? 'Rotation key setup is complete; it is safe to trigger.'
            : `Rotation key setup is '${status}'. Triggering now would spend a credit and fail inside the engine.`,
        });
      } catch (e) {
        return fail(e instanceof Error ? e.message : 'get_rotation_status failed');
      }
    },
  );

  // ---- release (not host-gated; see the header note in toolkit.ts) ----
  // Composes family 2 (local crypto) + a family 1 upload, mirroring
  // lib.sh releaser_flow:
  //   1. crypto partial-decrypt --context-spec --input <result> --secret-key
  //      <share> --output <partial> [--lead] --json
  //   2. crypto sign --input <partial> --secret-key <signing> --output <sig> --json
  //      (sign writes the RAW 64-byte signature to --output; its --json does NOT
  //       emit hex, so we read the sig file and hex-encode -> 128 hex chars,
  //       exactly like the script's `xxd -p`.)
  //   3. multipart POST /api/executions/{id}/partial-decrypt  file=<partial bytes>
  //      header x-jl-signature=<hex>. Server enforces state==awaiting-release and
  //      caller==releaser (the releaser is whoever is NOT the result viewer,
  //      derived from resultVisibility). On success state -> released.
  // Returns the resulting state only; never plaintext/secret bytes/api key.
  // NEEDS A READ-WRITE MCP KEY (the default read-only key will 403).
  server.tool(
    'release',
    'Release an execution result to the other party: partial-decrypt the result, sign the partial, and upload it. The grant governs this (function, runs remaining, expiry, named partner, result visibility) and the platform enforces it; the releasing agent should validate the request against the grant before calling. The MCP never sees plaintext. Returns the new state only. Requires a read-write MCP key (the default read-only key will 403).',
    {
      executionId: z.string().describe('Execution id (must be awaiting-release; caller must be the releaser)'),
      resultCiphertext: z.string().describe('Workdir-relative downloaded result-ciphertext file name'),
      secretKey: z.string().describe('Workdir-relative FHE secret-share file name'),
      signingKey: z.string().describe('Workdir-relative Ed25519 signing-secret file name'),
      contextSpec: z.string().describe('Crypto context spec'),
      partialOutput: z.string().optional().describe('Workdir-relative output partial file name (default: release-partial.bin)'),
      signatureOutput: z.string().optional().describe('Workdir-relative output signature file name (default: release-partial.sig)'),
      lead: z.boolean().optional().describe('True if this party has the keysetup-lead role'),
    },
    async (p) => {
      // No forced human prompt. The grant governs release (function, runs
      // remaining, expiry, named partner, result visibility) and the platform
      // enforces it (awaiting-release state + releaser identity + expiry/count).
      // The releasing agent should validate the request against the grant first;
      // the MCP never sees plaintext - this only uploads an encrypted partial.
      try {
        const resultPath = resolveInWorkdir(p.resultCiphertext);
        const secretPath = resolveInWorkdir(p.secretKey);
        const signingPath = resolveInWorkdir(p.signingKey);
        const partialName = p.partialOutput ?? 'release-partial.bin';
        const sigName = p.signatureOutput ?? 'release-partial.sig';
        const partialPath = resolveInWorkdir(partialName);
        const sigPath = resolveInWorkdir(sigName);

        // 2. partial-decrypt
        const pdArgs = [
          'crypto', 'partial-decrypt',
          '--context-spec', p.contextSpec,
          '--input', resultPath,
          '--secret-key', secretPath,
          '--output', partialPath,
        ];
        if (p.lead) pdArgs.push('--lead');
        pdArgs.push('--json');
        const pd = await runCli(pdArgs);
        if (!pd.ok) return fail(pd.error || 'partial-decrypt failed', { exitCode: pd.exitCode });

        // 3. sign the partial bytes (raw 64-byte sig to disk)
        const signArgs = [
          'crypto', 'sign',
          '--input', partialPath,
          '--secret-key', signingPath,
          '--output', sigPath,
          '--json',
        ];
        const sign = await runCli(signArgs);
        if (!sign.ok) return fail(sign.error || 'sign failed', { exitCode: sign.exitCode });

        // 4. read sig bytes, hex-encode (Ed25519 = 64 bytes -> 128 hex chars),
        //    matching the script's `xxd -p`.
        const sigBytes = await readFile(sigPath);
        const sigHex = sigBytes.toString('hex');
        if (sigHex.length !== 128) {
          return fail(`signature is ${sigHex.length} hex chars, expected 128`);
        }

        // 5. multipart upload of the partial + signature header
        const partialBytes = await readFile(partialPath);
        const form = new FormData();
        form.append('file', new Blob([new Uint8Array(partialBytes)]), partialName);
        const resp = await api.postMultipart(
          `/api/executions/${p.executionId}/partial-decrypt`,
          form,
          { 'x-jl-signature': sigHex },
        ) as Record<string, unknown>;
        return ok({ state: resp.state });
      } catch (e) {
        return fail(e instanceof Error ? e.message : 'release failed');
      }
    },
  );
}

/**
 * Send a SHARDED large-dataset PSI dataset: P bundle files plus the manifest that ties them
 * together.
 *
 * The shards go one at a time through the signed-URL flow, streamed from disk. At sharding
 * sizes the dataset is gigabytes and a shard is tens of megabytes, so neither the whole dataset nor
 * one shard is ever held in memory here. URLs come back in windows because a signed URL is ~1 KB of
 * signature and P can be thousands; the platform says where to continue.
 *
 * RESUMABLE. `declaredBytes` goes up front so the platform can refuse an upload that
 * cannot fit the storage quota BEFORE gigabytes move, rather than after. With `resumeDatasetId`
 * the windows carry only the shards not already in storage — which the platform decides by looking
 * at the objects, not by believing this client, since a client that crashed does not know what
 * arrived. And when a PUT fails, the failure names the datasetId to resume from, because an agent
 * that loses it has no way back to the gigabytes it already sent.
 *
 * The manifest is sent to `confirm` LAST and is what makes the P objects one dataset: the platform
 * checks every shard is in storage at the size the manifest declares (and verifies its checksum
 * when the dataset is small enough to read back), then records the shard list the execution's
 * fan-out reads. Nothing is registered until every shard is there, so an interrupted upload leaves
 * no half-dataset behind — only objects, which re-running this replaces.
 */
async function uploadSharded(
    api: JulennyApiClient,
    p: {
        file: string; name: string; description?: string; permissionId?: string; projectId?: string;
        kind?: string; retentionDays?: number; manifestPath: string; psiEncoding?: Record<string, unknown>;
        resumeDatasetId?: string;
    },
) {
    const manifest = JSON.parse(await readFile(p.manifestPath, 'utf-8')) as Record<string, unknown>;
    const shardFiles = manifest.shardFiles as Array<{ shard: number; file: string; bytes: number }> | undefined;
    const shards = Number(manifest.shards);
    if (!Array.isArray(shardFiles) || !Number.isInteger(shards) || shardFiles.length !== shards) {
        return fail(`${p.file}.manifest.json is damaged. Encrypt the file again.`);
    }

    // The manifest names each shard by its own FILE NAME, written beside the output the encoder was
    // given. Resolving each through the workdir keeps the confinement contract: a manifest is data,
    // and data does not get to name paths outside the working folder.
    const byShard = new Map<number, { path: string; bytes: number }>();
    for (const entry of shardFiles) {
        byShard.set(entry.shard, { path: resolveInWorkdir(entry.file), bytes: entry.bytes });
    }

    // Declared up front so the platform can refuse an upload that cannot fit the plan's storage
    // quota before any of it moves, and so a RESUME can tell a shard that arrived from one that
    // arrived half-way: without the expected sizes the platform can only see that an object
    // exists, and a PUT that died leaves one that does. Both are claims; `confirm` checks them
    // against the manifest and the bytes actually stored.
    const urlBody: Record<string, unknown> = {
        name: p.name,
        shards,
        declaredBytes: Number(manifest.bytes) || 0,
        shardBytes: Array.from({ length: shards }, (_, i) => byShard.get(i)?.bytes ?? 0),
    };
    if (p.permissionId) urlBody.permissionId = p.permissionId;
    if (p.projectId) urlBody.projectId = p.projectId;
    const resuming = typeof p.resumeDatasetId === 'string' && p.resumeDatasetId.length > 0;

    let datasetId: string | undefined = resuming ? p.resumeDatasetId : undefined;
    let from: number | null = 0;
    let uploaded = 0;
    let bytes = 0;
    let skipped = 0;
    while (from !== null) {
        const resp = await api.post('/api/fhe-data-upload/upload-url', {
            ...urlBody,
            ...(datasetId ? { datasetId } : {}),
            ...(resuming ? { resume: true } : {}),
            shardFrom: from,
        }) as Record<string, unknown>;
        datasetId = (resp.datasetId as string | undefined) ?? datasetId;
        const urls = resp.shardUrls as Array<{ shard: number; uploadUrl: string; contentLengthRange?: string }> | undefined;
        if (!datasetId || !Array.isArray(urls)) {
            return fail(`The platform did not return an upload link for every part: ${JSON.stringify(resp)}`);
        }
        if (typeof resp.missingShards === 'number') skipped = shards - resp.missingShards;
        for (const { shard, uploadUrl, contentLengthRange } of urls) {
            const local = byShard.get(shard);
            if (!local) return fail(`The manifest has no entry for part ${shard}. Encrypt the file again.`);
            try {
                await api.putSignedUrlFromFile(uploadUrl, local.path, 'application/octet-stream', contentLengthRange);
            } catch (e) {
                // An agent that loses the datasetId has no way back to the gigabytes already sent,
                // so the failure carries it rather than only saying that a PUT failed.
                return fail(
                    `Part ${shard} failed to upload: ${e instanceof Error ? e.message : String(e)}`,
                    {
                        datasetId, shardsUploaded: uploaded, shards,
                        resumeWith: { tool: 'upload', file: p.file, resumeDatasetId: datasetId },
                    },
                );
            }
            uploaded++;
            bytes += local.bytes;
        }
        from = (resp.nextShard as number | null) ?? null;
    }

    const confirmBody: Record<string, unknown> = {
        datasetId,
        name: p.name,
        kind: p.kind || 'ciphertext',
        fileName: p.file,
        retentionDays: p.retentionDays ?? 90,
        shardManifest: manifest,
    };
    if (p.description) confirmBody.description = p.description;
    if (p.permissionId) confirmBody.permissionId = p.permissionId;
    if (p.projectId) confirmBody.projectId = p.projectId;
    if (p.psiEncoding) confirmBody.psiEncoding = p.psiEncoding;
    const confirmResp = await api.post('/api/fhe-data-upload/confirm', confirmBody) as Record<string, unknown>;
    return ok({
        datasetId: (confirmResp.datasetId as string) || datasetId,
        via: resuming ? 'signed-url-sharded-resumed' : 'signed-url-sharded',
        shards,
        shardsUploaded: uploaded,
        ...(skipped > 0 ? { shardsAlreadyPresent: skipped } : {}),
        bytes,
        integrity: confirmResp.integrity ?? null,
    });
}
