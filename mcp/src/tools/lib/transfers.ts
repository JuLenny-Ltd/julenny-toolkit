// Long transfers in the background of this connector process.
//
// An MCP client waits only so long for a tool reply, and a key share can be over a gigabyte.
// A verb that moved such a file inside one call would outlast that wait: the assistant would
// see a timeout and could retry (starting a second transfer to the same file) or conclude that
// nothing had been sent. So a long transfer runs here instead. The verb waits a short, fixed
// window for it; if it is not finished by then, the verb answers with a transfer id and
// transfer_status reports the transfer until it is done. Progress notifications are sent while
// the verb waits, for clients that ask for them, but the status verb is what carries the state.
//
// A transfer exposes bytes, states and steps only, never file contents. transferView() is the
// one place that decides which fields leave this module.

import { createHash, randomBytes } from 'node:crypto';
import { createReadStream, createWriteStream, statSync } from 'node:fs';
import { rename, stat, unlink } from 'node:fs/promises';
import { Readable, Transform } from 'node:stream';
import { pipeline } from 'node:stream/promises';
import type { ReadableStream as NodeWebReadableStream } from 'node:stream/web';

/** How long a verb waits for its transfer before answering with a transfer id. Well inside
 *  the time an MCP client waits for a tool reply. */
export const TRANSFER_WAIT_MS = 20_000;

/** The shortest gap between two progress notifications. */
export const PROGRESS_INTERVAL_MS = 2_000;

let waitMs = TRANSFER_WAIT_MS;
/** The wait window in use. Tests shorten it; nothing else changes it. */
export const transferWaitMs = () => waitMs;
export function setTransferWaitMs(ms: number) { waitMs = ms; }

export type TransferKind = 'upload' | 'download';
export type TransferState = 'running' | 'done' | 'failed';

export interface TransferMeta {
  kind: TransferKind;
  /** The verb that started the transfer. */
  verb: string;
  permissionId: string;
  messageType?: string;
  keyType?: string;
  /** The local file sent (upload) or written (download). */
  path: string;
  bytesTotal?: number | null;
}

/** A failed transfer stops being listed for next_step after this long. The platform's own
 *  state still says what is left to do; this only stops an old failure being put first. */
export const FAILED_TRANSFER_LISTED_MS = 30 * 60_000;

export interface Transfer {
  readonly id: string;
  readonly dedupeKey: string;
  readonly kind: TransferKind;
  readonly verb: string;
  readonly permissionId: string;
  readonly messageType?: string;
  readonly keyType?: string;
  readonly path: string;
  state: TransferState;
  bytesDone: number;
  bytesTotal: number | null;
  sha256?: string;
  error?: string;
  /** The verb's final answer, exactly what it returns when it finishes inside the window. */
  result?: Record<string, unknown>;
  readonly startedAt: number;
  finishedAt?: number;
  /** Resolves when the transfer is done or failed. Never rejects. */
  settled: Promise<void>;
}

/** What a running transfer may report about itself. */
export interface TransferControl {
  progress(bytesDone: number): void;
  setTotal(bytesTotal: number | null): void;
  setSha256(sha256Hex: string): void;
}

/** The background work: every remaining step of the verb. Returns the verb's final answer;
 *  throws to fail, with the message the verb would have failed with. */
export type TransferRun = (ctl: TransferControl) => Promise<Record<string, unknown>>;

/** Transfers of the same thing (direction, permission, message or key type) under any dedupe
 *  key: a success of one makes an earlier failure of another moot. */
const relatedKey = (t: Pick<Transfer, 'kind' | 'permissionId' | 'messageType' | 'keyType' | 'verb'>) =>
  `${t.kind}:${t.permissionId}:${t.messageType ?? t.keyType ?? t.verb}`;

export class TransferRegistry {
  private readonly byId = new Map<string, Transfer>();
  /** dedupe key -> id of the latest transfer started under it */
  private readonly latest = new Map<string, string>();

  constructor(private readonly keep = 200) {}

  /**
   * Start a transfer, or join the one already under this key.
   *
   * Running: that transfer is returned, so a repeat call never starts a second copy. Done or
   * failed: a new transfer starts. A finished transfer is never the answer to a new call: the
   * platform may have lost or reset a message since (a keysetup restart), and only sending it
   * again registers it. A repeat download stays cheap, because downloadToFile keeps a file
   * that already has the checksum the sender signed.
   */
  startOrJoin(
    dedupeKey: string,
    meta: TransferMeta,
    run: TransferRun,
  ): { transfer: Transfer; joined: boolean } {
    const prevId = this.latest.get(dedupeKey);
    const prev = prevId ? this.byId.get(prevId) : undefined;
    if (prev?.state === 'running') return { transfer: prev, joined: true };

    const t: Transfer = {
      id: `tr-${randomBytes(6).toString('hex')}`,
      dedupeKey,
      kind: meta.kind,
      verb: meta.verb,
      permissionId: meta.permissionId,
      ...(meta.messageType !== undefined ? { messageType: meta.messageType } : {}),
      ...(meta.keyType !== undefined ? { keyType: meta.keyType } : {}),
      path: meta.path,
      state: 'running',
      bytesDone: 0,
      bytesTotal: meta.bytesTotal ?? null,
      startedAt: Date.now(),
      settled: Promise.resolve(),
    };
    const ctl: TransferControl = {
      progress: (n) => { if (t.state === 'running') t.bytesDone = n; },
      setTotal: (n) => { if (t.state === 'running') t.bytesTotal = n; },
      setSha256: (hex) => { t.sha256 = hex; },
    };
    t.settled = (async () => {
      try {
        const result = await run(ctl);
        t.result = result;
        if (t.bytesTotal !== null) t.bytesDone = t.bytesTotal;
        t.state = 'done';
        this.forgetFailedRelatedTo(t);
      } catch (e) {
        t.error = e instanceof Error ? e.message : String(e);
        t.state = 'failed';
      }
      t.finishedAt = Date.now();
    })();

    this.byId.set(t.id, t);
    this.latest.set(dedupeKey, t.id);
    this.prune();
    return { transfer: t, joined: false };
  }

  get(id: string): Transfer | undefined {
    return this.byId.get(id);
  }

  /** A running download writing `path`, if any. Two downloads to one file would interleave
   *  their partial files, whatever messages they carry. */
  runningDownloadTo(path: string): Transfer | undefined {
    for (const t of this.byId.values()) {
      if (t.state === 'running' && t.kind === 'download' && t.path === path) return t;
    }
    return undefined;
  }

  /** The latest transfer under each key, oldest first, optionally for one permission. A
   *  failed transfer that was restarted is not listed; its restart is, and so is not one
   *  whose related transfer has since succeeded. `failedWithinMs` also leaves out failures
   *  older than that. */
  list(filter: { permissionId?: string; states?: TransferState[]; failedWithinMs?: number } = {}): Transfer[] {
    const out: Transfer[] = [];
    const now = Date.now();
    for (const id of this.latest.values()) {
      const t = this.byId.get(id);
      if (!t) continue;
      if (filter.permissionId && t.permissionId !== filter.permissionId) continue;
      if (filter.states && !filter.states.includes(t.state)) continue;
      if (filter.failedWithinMs !== undefined && t.state === 'failed'
        && now - (t.finishedAt ?? t.startedAt) > filter.failedWithinMs) continue;
      out.push(t);
    }
    return out.sort((a, b) => a.startedAt - b.startedAt);
  }

  /** A failure of the same thing under another key (another output name, an earlier call)
   *  is moot once this transfer succeeded: stop listing it. transfer_status by id still
   *  reports it. */
  private forgetFailedRelatedTo(done: Transfer) {
    const key = relatedKey(done);
    for (const [dedupeKey, id] of [...this.latest]) {
      const t = this.byId.get(id);
      if (t && t.state === 'failed' && relatedKey(t) === key) this.latest.delete(dedupeKey);
    }
  }

  /** Forget the oldest finished transfers past `keep`; running ones are never dropped. */
  private prune() {
    if (this.byId.size <= this.keep) return;
    const finished = [...this.byId.values()]
      .filter((t) => t.state !== 'running')
      .sort((a, b) => a.startedAt - b.startedAt);
    for (const t of finished) {
      if (this.byId.size <= this.keep) break;
      this.byId.delete(t.id);
      if (this.latest.get(t.dedupeKey) === t.id) this.latest.delete(t.dedupeKey);
    }
  }
}

/** The registry every verb in this process shares. */
export const transfers = new TransferRegistry();

const percentOf = (t: Transfer): number | null => {
  if (t.state === 'done') return 100;
  if (!t.bytesTotal || t.bytesTotal <= 0) return null;
  return Math.min(100, Math.floor((t.bytesDone * 100) / t.bytesTotal));
};

/**
 * What a transfer reports, as an explicit allowlist: id, verb, kind, message or key type,
 * state, bytes, percent, the sha256 once done, the error once failed, the output path of a
 * download, and (when asked) the verb's final answer once done.
 */
export function transferView(t: Transfer, opts: { withResult?: boolean } = {}): Record<string, unknown> {
  return {
    transferId: t.id,
    verb: t.verb,
    kind: t.kind,
    ...(t.messageType !== undefined ? { messageType: t.messageType } : {}),
    ...(t.keyType !== undefined ? { keyType: t.keyType } : {}),
    state: t.state,
    bytesDone: t.bytesDone,
    bytesTotal: t.bytesTotal,
    percent: percentOf(t),
    ...(t.state === 'done' && t.sha256 ? { sha256: t.sha256 } : {}),
    ...(t.state === 'failed' ? { error: t.error ?? 'the transfer failed' } : {}),
    ...(t.kind === 'download' ? { output: t.path } : {}),
    ...(opts.withResult && t.state === 'done' && t.result ? { result: t.result } : {}),
  };
}

/** How a transfer is named in prose: its message or key type, else its verb. */
export const transferLabel = (t: Transfer) => `${t.kind} of ${t.messageType ?? t.keyType ?? t.verb}`;

const plainBytes = (n: number) => n >= 1e9 ? `${(n / 1e9).toFixed(1)} GB` : `${Math.round(n / 1e6)} MB`;

export function progressText(t: Transfer): string {
  const pct = percentOf(t);
  return t.bytesTotal
    ? `${plainBytes(t.bytesDone)} of ${plainBytes(t.bytesTotal)}${pct !== null ? `, ${pct}%` : ''}`
    : `${plainBytes(t.bytesDone)} so far`;
}

/** What the assistant is told while a transfer is still running. */
export function runningSummary(t: Transfer): string {
  const side = t.kind === 'download'
    ? 'The file is on the platform and is being downloaded to this machine.'
    : 'The file is being sent from this machine.';
  return `The ${transferLabel(t)} continues in the background (${progressText(t)}). ${side} `
    + `Call transfer_status(transferId=${t.id}) until it reports done; it then carries this verb's result. `
    + `Do not call ${t.verb} again: a repeat call joins this same transfer and starts nothing new. `
    + 'A tool timeout here does not mean the data is missing; the transfer is still running.';
}

/** The part of a tool handler's `extra` used for progress notifications. */
export interface ProgressSink {
  _meta?: { progressToken?: string | number };
  sendNotification?(n: {
    method: 'notifications/progress';
    params: { progressToken: string | number; progress: number; total?: number };
  }): Promise<void>;
}

/**
 * Wait up to `ms` for the transfer to settle. While waiting, and only when the client sent a
 * progress token, send a progress notification at most every PROGRESS_INTERVAL_MS, and only
 * when the byte count has grown (the protocol requires progress to increase).
 */
export async function waitForTransfer(t: Transfer, ms: number, sink?: ProgressSink): Promise<void> {
  if (t.state !== 'running' || ms <= 0) return;
  const token = sink?._meta?.progressToken;
  let lastSent = -1;
  const tick = token !== undefined && sink?.sendNotification
    ? setInterval(() => {
      if (t.state !== 'running' || t.bytesDone <= lastSent) return;
      lastSent = t.bytesDone;
      sink.sendNotification!({
        method: 'notifications/progress',
        params: { progressToken: token, progress: t.bytesDone, ...(t.bytesTotal !== null ? { total: t.bytesTotal } : {}) },
      }).catch(() => { /* a notification that cannot be sent changes nothing */ });
    }, PROGRESS_INTERVAL_MS)
    : undefined;
  let timer: NodeJS.Timeout | undefined;
  try {
    await Promise.race([t.settled, new Promise<void>((res) => { timer = setTimeout(res, ms); })]);
  } finally {
    if (timer) clearTimeout(timer);
    if (tick) clearInterval(tick);
  }
}

type ToolReply = { content: Array<{ type: 'text'; text: string }>; isError?: boolean };
const okReply = (obj: Record<string, unknown>): ToolReply => ({
  content: [{ type: 'text', text: JSON.stringify({ ok: true, ...obj }, null, 2) }],
});
const failReply = (error: string, extra: Record<string, unknown> = {}): ToolReply => ({
  content: [{ type: 'text', text: JSON.stringify({ ok: false, error, ...extra }, null, 2) }],
  isError: true,
});

/**
 * A verb's answer for its transfer, after the wait window: the verb's normal result when the
 * transfer is done, its normal failure when it failed, otherwise the transfer id and a plain
 * instruction to poll transfer_status.
 */
export async function replyForTransfer(t: Transfer, sink?: ProgressSink, ms = transferWaitMs()): Promise<ToolReply> {
  await waitForTransfer(t, ms, sink);
  if (t.state === 'done') return okReply(t.result ?? {});
  if (t.state === 'failed') return failReply(t.error ?? `${t.verb} failed`);
  return okReply({
    transferId: t.id,
    state: 'running',
    bytesDone: t.bytesDone,
    bytesTotal: t.bytesTotal,
    summary: runningSummary(t),
  });
}

/** sha256 of a file, streamed: key material runs to gigabytes. */
export function sha256OfFile(path: string): Promise<string> {
  return new Promise<string>((resolve, reject) => {
    const h = createHash('sha256');
    const rs = createReadStream(path);
    rs.on('data', (c) => h.update(c));
    rs.on('end', () => resolve(h.digest('hex')));
    rs.on('error', reject);
  });
}

/** The file at `path` exists and has exactly `size` bytes. */
export function fileHasSize(path: string, size: number): boolean {
  try { return statSync(path).size === size; } catch { return false; }
}

/** A size or checksum that does not match what the platform said the file is. */
export class TransferIntegrityError extends Error {}

/** A lowercase sha256 hex string, or undefined when `v` is not one. */
export function sha256HexOrUndefined(v: unknown): string | undefined {
  return typeof v === 'string' && /^[0-9a-fA-F]{64}$/.test(v) ? v.toLowerCase() : undefined;
}

/** A non-negative whole byte count, or undefined. */
export function byteCountOrUndefined(v: unknown): number | undefined {
  return typeof v === 'number' && Number.isSafeInteger(v) && v >= 0 ? v : undefined;
}

/**
 * Download `url` (a signed object-storage link: no API key is sent) to `out`.
 *
 * The body is streamed to `<out>.part` and hashed on the way, never held in memory. The size
 * and, when known, the sha256 are checked before the file becomes `<out>`; on a mismatch the
 * `.part` file is deleted and a TransferIntegrityError thrown, so a damaged file never takes
 * the real name. When `<out>` already holds the expected sha256 nothing is downloaded. Without
 * an expected sha256 an existing file is never trusted: same-sized files are normal here.
 */
export async function downloadToFile(args: {
  url: string;
  out: string;
  expectedSha256?: string;
  expectedSize?: number;
  onProgress?: (bytesDone: number) => void;
  onTotal?: (bytesTotal: number) => void;
}): Promise<{ sha256: string; bytes: number; alreadyPresent: boolean }> {
  if (args.expectedSha256) {
    const existing = await stat(args.out).catch(() => null);
    if (existing?.isFile() && (args.expectedSize === undefined || existing.size === args.expectedSize)) {
      const sha = await sha256OfFile(args.out);
      if (sha === args.expectedSha256) return { sha256: sha, bytes: existing.size, alreadyPresent: true };
    }
  }

  const res = await fetch(args.url);
  if (!res.ok) throw new Error(`download failed with HTTP ${res.status}`);
  if (!res.body) throw new Error('the download returned no data');
  if (args.expectedSize === undefined) {
    const length = Number(res.headers.get('content-length'));
    if (Number.isSafeInteger(length) && length > 0) args.onTotal?.(length);
  }

  const part = `${args.out}.part`;
  const hash = createHash('sha256');
  let bytes = 0;
  const meter = new Transform({
    transform(chunk: Buffer, _enc, cb) {
      hash.update(chunk);
      bytes += chunk.length;
      args.onProgress?.(bytes);
      cb(null, chunk);
    },
  });
  try {
    await pipeline(
      Readable.fromWeb(res.body as unknown as NodeWebReadableStream<Uint8Array>),
      meter,
      createWriteStream(part),
    );
  } catch (e) {
    await unlink(part).catch(() => {});
    throw e;
  }

  const sha256 = hash.digest('hex');
  if (args.expectedSize !== undefined && bytes !== args.expectedSize) {
    await unlink(part).catch(() => {});
    throw new TransferIntegrityError(
      `The download was ${bytes} bytes, but the platform lists ${args.expectedSize}. `
      + 'The incomplete file was deleted; call the verb again to retry.',
    );
  }
  if (args.expectedSha256 && sha256 !== args.expectedSha256) {
    await unlink(part).catch(() => {});
    throw new TransferIntegrityError(
      'The downloaded file does not match the checksum the sender signed. '
      + 'It was deleted; call the verb again to retry.',
    );
  }
  await rename(part, args.out);
  return { sha256, bytes, alreadyPresent: false };
}
