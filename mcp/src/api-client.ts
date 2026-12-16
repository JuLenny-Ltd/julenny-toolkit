// Public default. JULENNY_API_URL is the BARE base URL (e.g. https://julenny.net),
// with no /mcp and no /api suffix - this client appends /api/... itself.
import { createReadStream } from 'node:fs';
import { stat } from 'node:fs/promises';
import { Transform, pipeline } from 'node:stream';

const DEFAULT_BASE_URL = 'https://julenny.net';

export class JulennyApiClient {
  private baseUrl: string;
  private apiKey: string;

  constructor(apiKey: string, baseUrl?: string) {
    this.apiKey = apiKey;
    this.baseUrl = baseUrl || process.env.JULENNY_API_URL || DEFAULT_BASE_URL;
  }

  private async request(path: string, options: RequestInit = {}): Promise<Response> {
    const url = `${this.baseUrl}${path}`;
    const headers: Record<string, string> = {
      'x-api-key': this.apiKey,
      ...(options.headers as Record<string, string> || {}),
    };
    if (!headers['Content-Type'] && options.method && options.method !== 'GET') {
      headers['Content-Type'] = 'application/json';
    }
    return fetch(url, { ...options, headers });
  }

  async get(path: string) {
    const res = await this.request(path);
    if (!res.ok) {
      const err = await res.json().catch(() => ({ error: res.statusText }));
      throw new Error(err.error || `API error ${res.status}`);
    }
    return res.json();
  }

  async post(path: string, body?: unknown) {
    const res = await this.request(path, {
      method: 'POST',
      body: body ? JSON.stringify(body) : undefined,
    });
    if (!res.ok) {
      const err = await res.json().catch(() => ({ error: res.statusText }));
      throw new Error(err.error || `API error ${res.status}`);
    }
    return res.json();
  }

  async patch(path: string, body?: unknown) {
    const res = await this.request(path, {
      method: 'PATCH',
      body: body ? JSON.stringify(body) : undefined,
    });
    if (!res.ok) {
      const err = await res.json().catch(() => ({ error: res.statusText }));
      throw new Error(err.error || `API error ${res.status}`);
    }
    return res.json();
  }

  async put(path: string, body?: unknown) {
    const res = await this.request(path, {
      method: 'PUT',
      body: body ? JSON.stringify(body) : undefined,
    });
    if (!res.ok) {
      const err = await res.json().catch(() => ({ error: res.statusText }));
      throw new Error(err.error || `API error ${res.status}`);
    }
    return res.json();
  }

  // ---- pipeline (data/result/key-exchange) helpers ----
  // These move CIPHERTEXT and ENCRYPTED key material only. Never plaintext,
  // never key bytes in the clear, never the API key in a body/return.

  /**
   * POST multipart/form-data to a backend API path with x-api-key auth.
   * Do NOT set Content-Type manually: fetch derives the multipart boundary
   * from the FormData body. `extraHeaders` carries non-content headers
   * (e.g. x-jl-signature for release). Returns parsed JSON; throws on !ok.
   */
  async postMultipart(
    path: string,
    formData: FormData,
    extraHeaders: Record<string, string> = {},
  ) {
    const url = `${this.baseUrl}${path}`;
    const res = await fetch(url, {
      method: 'POST',
      headers: {
        'x-api-key': this.apiKey,
        ...extraHeaders,
      },
      body: formData,
    });
    if (!res.ok) {
      const err = await res.json().catch(() => ({ error: res.statusText }));
      throw new Error(err.error || `API error ${res.status}`);
    }
    return res.json();
  }

  /**
   * GET a path with x-api-key auth and return the raw response body as a
   * Buffer. Used for result download (the result is still ciphertext).
   */
  async getBytes(path: string): Promise<Buffer> {
    const res = await this.request(path);
    if (!res.ok) {
      const err = await res.json().catch(() => ({ error: res.statusText }));
      throw new Error(err.error || `API error ${res.status}`);
    }
    const ab = await res.arrayBuffer();
    return Buffer.from(ab);
  }

  /**
   * GET an ABSOLUTE pre-signed URL with NO x-api-key (the URL already carries its own
   * authorization, and sending the key to object storage would leak it to a host that
   * has no business holding it). Used to re-fetch public key material named by the key
   * manifest.
   */
  async getBytesFromUrl(absoluteUrl: string): Promise<Buffer> {
    const res = await fetch(absoluteUrl);
    if (!res.ok) {
      throw new Error(`download failed with HTTP ${res.status}`);
    }
    const ab = await res.arrayBuffer();
    return Buffer.from(ab);
  }

  /**
   * PUT bytes to an ABSOLUTE pre-signed URL with NO x-api-key (the URL is
   * already authorized). Used for signed-URL key-exchange uploads.
   */
  async putSignedUrl(
    absoluteUrl: string,
    body: Buffer,
    contentType = 'application/octet-stream',
  ): Promise<void> {
    const res = await fetch(absoluteUrl, {
      method: 'PUT',
      headers: { 'Content-Type': contentType },
      // Wrap in a Blob so it satisfies fetch's BodyInit typing. Copy into a
      // fresh Uint8Array first so the BlobPart is backed by a plain ArrayBuffer
      // (a raw Node Buffer's ArrayBufferLike backing is rejected by the typing).
      body: new Blob([new Uint8Array(body)]),
    });
    if (!res.ok) {
      throw new Error(`signed-URL PUT failed: HTTP ${res.status}`);
    }
  }

  /**
   * PUT a file to an ABSOLUTE pre-signed URL by STREAMING it from disk, so a
   * large dataset (e.g. the ~190MB decision-tree model bundle) is never held
   * fully in memory. Content-Length is set explicitly from the file size so the
   * signed URL still gets a fixed-length PUT (object storage rejects chunked
   * transfer here). Used for large-dataset uploads; small payloads that must be
   * signed still use putSignedUrl(buffer).
   */
  /**
   * PUT a file to a signed URL.
   *
   * `contentLengthRange` is the value the platform returned beside the URL. The URL is signed over
   * that header, so it has to go back verbatim: GCS recomputes the signature including it, and a
   * PUT that omits it or changes it is refused with a 403 rather than accepted unbounded. It is
   * also the size limit itself - the platform signs each link for exactly the bytes it was told to
   * expect, so a file that has changed on disk since the URL was minted fails here rather than
   * landing and being paid for.
   *
   * `onProgress`, when given, sees every chunk as it goes out, with the running byte count, so a
   * caller can report progress and hash the file in the same single read. The chunks pass
   * through a Transform rather than a 'data' listener on the file stream, which would compete
   * with fetch for the stream's contents.
   */
  async putSignedUrlFromFile(
    absoluteUrl: string,
    filePath: string,
    contentType = 'application/octet-stream',
    contentLengthRange?: string,
    onProgress?: (bytesDone: number, chunk: Buffer) => void,
  ): Promise<void> {
    const { size } = await stat(filePath);
    const file = createReadStream(filePath);
    let body: NodeJS.ReadableStream = file;
    let meter: Transform | undefined;
    if (onProgress) {
      let sent = 0;
      meter = new Transform({
        transform(chunk: Buffer, _enc, cb) {
          sent += chunk.length;
          onProgress(sent, chunk);
          cb(null, chunk);
        },
      });
      // pipeline() destroys the meter with the read error, so fetch sees the failure.
      pipeline(file, meter, () => { /* errors reach fetch through the destroyed meter */ });
      body = meter;
    }
    // A request that fails before fetch has read or cancelled the body (no network, a bad
    // link) or that is refused leaves the streams open; close them so retries do not pile up
    // open handles on gigabyte files.
    const closeStreams = () => { meter?.destroy(); file.destroy(); };
    let res: Response;
    try {
      res = await fetch(absoluteUrl, {
        method: 'PUT',
        headers: {
          'Content-Type': contentType,
          'Content-Length': String(size),
          ...(contentLengthRange ? { 'x-goog-content-length-range': contentLengthRange } : {}),
        },
        body: body as unknown as BodyInit,
        // Node/undici requires duplex:'half' when the body is a stream.
        duplex: 'half',
      } as RequestInit & { duplex: 'half' });
    } catch (e) {
      closeStreams();
      throw e;
    }
    if (!res.ok) {
      closeStreams();
      // 403 or 400 on a bounded link is nearly always the size, not the credentials: say so, because
      // the status alone sends people to look at their API key. Object storage answers a body over
      // the signed range with 400, not 403.
      const hint = (res.status === 403 || res.status === 400) && contentLengthRange
        ? ` (the link accepts ${contentLengthRange.split(',')[1]} bytes and this file is ${size})`
        : '';
      throw new Error(`signed-URL PUT failed: HTTP ${res.status}${hint}`);
    }
  }
}
