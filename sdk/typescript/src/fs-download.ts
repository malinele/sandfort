/**
 * Reading a file download: whole into memory (optionally bounded by `maxBytes`) or chunk by
 * chunk. The bound is checked against `Content-Length` first and then against the running
 * total, and a body that passes it is cancelled at once, so memory never holds more than
 * `maxBytes` plus one chunk.
 */

import { InvalidResponseError, ValidationError, withRequestId } from "./errors.js";
import { concatChunks } from "./snapshot-export.js";
import { streamReadFailure } from "./stream-failure.js";
import type { CallOptions } from "./resilience.js";

export const TAR_MEDIA_TYPE = "application/x-tar";
const DOWNLOAD_STREAM = "the file download";

/** Per-call options of a file download. */
export interface DownloadOptions extends CallOptions {
  /**
   * Refuse a file larger than this many bytes: the read stops, the body is cancelled and
   * `InvalidResponseError` is thrown. A positive safe integer; absent means no limit.
   */
  maxBytes?: number;
}

/** What a download attempt read: an error body, a tar stream that was dropped, or the file. */
export type DownloadReply =
  | { kind: "error"; response: Response; text: string }
  | { kind: "tar" }
  | { kind: "too-large"; response: Response }
  | { kind: "file"; bytes: Uint8Array };

export function checkMaxBytes(maxBytes: number | undefined): number | undefined {
  if (maxBytes === undefined) return undefined;
  if (!Number.isSafeInteger(maxBytes) || maxBytes < 1) {
    throw new ValidationError(`maxBytes must be a positive integer, got ${String(maxBytes)}`);
  }
  return maxBytes;
}

export function tooLarge(path: string, maxBytes: number, response?: Response): InvalidResponseError {
  const message = `'${path}' is larger than maxBytes (${maxBytes})`;
  return new InvalidResponseError(withRequestId(message, response?.headers.get("x-request-id")));
}

export function mediaType(response: Response): string {
  const header = response.headers.get("content-type") ?? "";
  return (header.split(";")[0] ?? "").trim().toLowerCase();
}

/** Whether `Content-Length` already says the body is over `maxBytes`. */
function declaredTooLarge(response: Response, maxBytes: number): boolean {
  const header = response.headers.get("content-length");
  if (header === null || header.trim() === "") return false;
  const length = Number(header);
  return Number.isFinite(length) && length > maxBytes;
}

async function readBounded(response: Response, maxBytes: number): Promise<DownloadReply> {
  if (declaredTooLarge(response, maxBytes)) {
    await response.body?.cancel();
    return { kind: "too-large", response };
  }
  if (response.body === null) return { kind: "file", bytes: new Uint8Array(0) };
  const reader = response.body.getReader();
  const chunks: Uint8Array[] = [];
  let total = 0;
  for (;;) {
    const chunk = await reader.read();
    if (chunk.done) break;
    total += chunk.value.length;
    if (total > maxBytes) {
      await reader.cancel();
      return { kind: "too-large", response };
    }
    chunks.push(chunk.value);
  }
  return { kind: "file", bytes: concatChunks(chunks) };
}

/** Read one download reply; error statuses come back as values, never as throws. */
export async function readDownload(
  response: Response,
  maxBytes: number | undefined,
): Promise<DownloadReply> {
  if (!response.ok) return { kind: "error", response, text: await response.text() };
  if (mediaType(response) === TAR_MEDIA_TYPE) {
    await response.body?.cancel();
    return { kind: "tar" };
  }
  if (maxBytes !== undefined) return readBounded(response, maxBytes);
  return { kind: "file", bytes: new Uint8Array(await response.arrayBuffer()) };
}

/**
 * Yield the chunks of a live download response as they arrive. Reading to the end, stopping
 * early and aborting all cancel the body reader.
 */
export async function* streamDownload(
  response: Response,
  path: string,
  options: DownloadOptions,
  maxBytes: number | undefined,
): AsyncGenerator<Uint8Array, void, undefined> {
  const requestId = response.headers.get("x-request-id");
  if (mediaType(response) === TAR_MEDIA_TYPE) {
    await response.body?.cancel();
    throw new InvalidResponseError(
      withRequestId(`'${path}' is not a file: server sent '${TAR_MEDIA_TYPE}'`, requestId),
    );
  }
  if (maxBytes !== undefined && declaredTooLarge(response, maxBytes)) {
    await response.body?.cancel();
    throw tooLarge(path, maxBytes, response);
  }
  if (response.body === null) return;
  const reader = response.body.getReader();
  const close = (): void => void reader.cancel().catch(() => undefined);
  options.signal?.addEventListener("abort", close, { once: true });
  try {
    let total = 0;
    for (;;) {
      const chunk = await reader.read().catch((cause: unknown) => {
        throw streamReadFailure(DOWNLOAD_STREAM, cause, options.signal, requestId, response);
      });
      if (chunk.done) break;
      total += chunk.value.length;
      if (maxBytes !== undefined && total > maxBytes) throw tooLarge(path, maxBytes, response);
      yield chunk.value;
    }
    if (options.signal?.aborted === true) {
      throw streamReadFailure(DOWNLOAD_STREAM, undefined, options.signal, requestId, response);
    }
  } finally {
    options.signal?.removeEventListener("abort", close);
    close();
  }
}
