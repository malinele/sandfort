/**
 * Git toolbox of one sandbox, mirroring `sandfort_sdk.git.Git`: clone, status, add, commit,
 * push and pull. The python facade has no `log`, and neither does the server, so none here.
 *
 * A `GitCredential` is passed per call and serialized only into that request's JSON body
 * (`credential: {username, token}`); it is never stored, and never put in a header or URL.
 */

import { ValidationError } from "./errors.js";
import { warnIfInsecureGitUrl } from "./insecure-git-url.js";
import { asArray, asRecord, compact, requiredString, stringOrNull } from "./models.js";
import { callArgs, type CallOptions } from "./resilience.js";
import type { Transport } from "./transport.js";

export const DEFAULT_REMOTE = "origin";

export interface GitCredential {
  username: string;
  token: string;
  /**
   * Optional (B87): `host` or `host:port`, the only host the server may use the credential for.
   * It is lowercased before it is sent. The SDK throws `ValidationError` before any request for
   * userinfo, a scheme, a path or a port outside 1..65535.
   */
  allowedHost?: string;
}

export interface GitFileStatus {
  path: string;
  index: string;
  worktree: string;
}

export interface GitStatus {
  branch: string | null;
  ahead: number;
  behind: number;
  files: readonly GitFileStatus[];
  /** True when no file is listed. */
  isClean: boolean;
}

/** Outcome of clone, add, push and pull; `output` is credential-scrubbed by the server. */
export interface GitResult {
  path: string;
  output: string;
}

export interface GitCommitResult {
  sha: string;
}

export interface GitCloneOptions extends CallOptions {
  branch?: string;
  depth?: number;
  credential?: GitCredential;
  /**
   * Declares that a credentialed `http://` url to a host that is not loopback is intended. Sent
   * as `allow_insecure_http` only when true. Without it such a call warns once
   * (`InsecureGitUrlWarning`, code `SANDFORT_INSECURE_GIT_URL`) and still runs.
   */
  allowInsecureHttp?: boolean;
}

export interface GitCommitOptions extends CallOptions {
  authorName?: string;
  authorEmail?: string;
}

export interface GitSyncOptions extends CallOptions {
  /** Remote name (default `"origin"`). */
  remote?: string;
  /**
   * Required with `remoteUrl`, and then a plain branch name: the server refuses (422) a refspec, a
   * full ref or `HEAD`, and a tag name fails in git (409). A push sends
   * `refs/heads/<branch>:refs/heads/<branch>` and moves `refs/remotes/<remote>/<branch>`, and a
   * credentialed pull is two steps. The fetch of
   * `+refs/heads/<branch>:refs/remotes/<remote>/<branch>` runs under the credential helper, then
   * the merge or rebase of the fetched commit runs after the helper is removed
   * (`branch.<current>.rebase` before `pull.rebase`, then `pull.ff`, as `git pull` chooses). A
   * diverged history with none of them set answers 409 with `exit_code` 128, after the fetch has
   * run. Filters, the Git LFS smudge and merge drivers get no credential, so an LFS object behind
   * an endpoint that needs the token fails the pull with 409. Without `remoteUrl` it is handed to
   * git as given.
   */
  branch?: string;
  credential?: GitCredential;
  /** As on `GitCloneOptions`: sent as `allow_insecure_http` only when true. */
  allowInsecureHttp?: boolean;
  /**
   * The http(s) url of the remote. Required together with `credential`, and a call with `remoteUrl`
   * must also name `branch`. The server refuses (422)
   * when the repository's remote names another scheme, host or path, or when the repository's own
   * git config sets keys that can redirect the credential or run a program (`filter.*` is not
   * refused), and it pushes or pulls against this url, not against whatever url the sandbox's own
   * git config names for `remote`. This is not a guarantee: any credential handed to a sandbox is
   * disclosed to the code running there, which can read it during the call or change the
   * repository config after the check. The helper answers only
   * git's prompt for the bound path, so a promisor remote at another path gets no token. A
   * submodule checkout cannot be pushed or pulled with a credential (422).
   */
  remoteUrl?: string;
}

function numberOr(value: unknown, fallback: number): number {
  return typeof value === "number" ? value : fallback;
}

const MAX_PORT = 65535;
const MAX_HOST_CHARS = 255;
// One way to split a name into labels (a dot is required between labels), so a failed match
// cannot backtrack exponentially.
const LABEL = "[a-z0-9_](?:[a-z0-9_-]{0,61}[a-z0-9_])?";
const HOST_PART = `${LABEL}(?:\\.${LABEL})*\\.?|\\[[0-9a-f:.]{2,39}\\]`;
const ALLOWED_HOST = new RegExp(`^(${HOST_PART})(?::([0-9]{1,5}))?$`);

/** Lowercase `host[:port]`; userinfo, a scheme, a path or a bad port throw `ValidationError`. */
function normalizeAllowedHost(value: string): string {
  const lowered = value.toLowerCase();
  const match = lowered.length > MAX_HOST_CHARS ? null : ALLOWED_HOST.exec(lowered);
  const port = match?.[2];
  if (match === null || (port !== undefined && (Number(port) < 1 || Number(port) > MAX_PORT))) {
    throw new ValidationError(
      "git credential allowedHost must be host or host:port, with no userinfo, scheme or path, " +
        "at most 255 characters and a port from 1 to 65535",
    );
  }
  return lowered;
}

function credentialPayload(credential: GitCredential): Record<string, string> {
  if (credential.username === "" || credential.token === "") {
    throw new ValidationError("git credential username and token must not be empty");
  }
  const payload = { username: credential.username, token: credential.token };
  if (credential.allowedHost === undefined) return payload;
  return { ...payload, allowed_host: normalizeAllowedHost(credential.allowedHost) };
}

/**
 * Drop unset fields, then append `credential` last (python `_body`), then warn when a
 * credential meets an insecure `http://` url (B74). `allow_insecure_http` is sent only when true.
 */
function body(
  fields: Record<string, unknown>,
  credential: GitCredential | undefined,
  insecure: { url: string | undefined; allow: boolean | undefined } = {
    url: undefined,
    allow: undefined,
  },
): Record<string, unknown> {
  const allow = insecure.allow === true;
  const out = compact({ ...fields, allow_insecure_http: allow ? true : undefined });
  const json =
    credential === undefined ? out : { ...out, credential: credentialPayload(credential) };
  warnIfInsecureGitUrl(insecure.url, credential !== undefined, allow);
  return json;
}

function syncBody(path: string, options: GitSyncOptions): Record<string, unknown> {
  if (options.credential !== undefined && options.remoteUrl === undefined) {
    throw new ValidationError("remoteUrl is required when a git credential is given");
  }
  return body(
    {
      path,
      remote: options.remote ?? DEFAULT_REMOTE,
      branch: options.branch,
      remote_url: options.remoteUrl,
    },
    options.credential,
    { url: options.remoteUrl, allow: options.allowInsecureHttp },
  );
}

export function gitStatusFromPayload(data: unknown): GitStatus {
  const raw = asRecord(data, "git status");
  const files = asArray(raw["files"] ?? [], "git status files").map((item): GitFileStatus => {
    const what = "git file status";
    const entry = asRecord(item, what);
    return {
      path: requiredString(entry, "path", what),
      index: requiredString(entry, "index", what),
      worktree: requiredString(entry, "worktree", what),
    };
  });
  return {
    branch: stringOrNull(raw["branch"]),
    ahead: numberOr(raw["ahead"], 0),
    behind: numberOr(raw["behind"], 0),
    files,
    isClean: files.length === 0,
  };
}

export function gitResultFromPayload(data: unknown): GitResult {
  const raw = asRecord(data, "git result");
  const output = raw["output"];
  return {
    path: requiredString(raw, "path", "git result"),
    output: typeof output === "string" ? output : "",
  };
}

export function gitCommitFromPayload(data: unknown): GitCommitResult {
  return { sha: requiredString(asRecord(data, "git commit"), "sha", "git commit") };
}

/** Git calls of one sandbox; `toolboxPath` is `/v1/sandboxes/{id}/toolbox`. */
export class Git {
  readonly #transport: Transport;
  readonly #basePath: string;

  constructor(transport: Transport, toolboxPath: string) {
    this.#transport = transport;
    this.#basePath = `${toolboxPath}/git`;
  }

  async clone(url: string, path: string, options: GitCloneOptions = {}): Promise<GitResult> {
    const json = body(
      { url, path, branch: options.branch, depth: options.depth },
      options.credential,
      { url, allow: options.allowInsecureHttp },
    );
    return gitResultFromPayload(await this.#post("clone", json, options));
  }

  async status(path: string, call: CallOptions = {}): Promise<GitStatus> {
    const reply = await this.#transport.request("GET", `${this.#basePath}/status`, {
      query: { path },
      ...callArgs(call),
    });
    return gitStatusFromPayload(reply);
  }

  /** Stage `files` (a path or a list of paths; default `["."]`). */
  async add(
    path: string,
    files: string | readonly string[] = ["."],
    call: CallOptions = {},
  ): Promise<GitResult> {
    const names = typeof files === "string" ? [files] : [...files];
    if (names.length === 0) throw new ValidationError("files must not be empty");
    return gitResultFromPayload(await this.#post("add", { path, files: names }, call));
  }

  async commit(
    path: string,
    message: string,
    options: GitCommitOptions = {},
  ): Promise<GitCommitResult> {
    if (message.trim() === "") throw new ValidationError("commit message must not be empty");
    const json = body(
      { path, message, author_name: options.authorName, author_email: options.authorEmail },
      undefined,
    );
    return gitCommitFromPayload(await this.#post("commit", json, options));
  }

  async push(path: string, options: GitSyncOptions = {}): Promise<GitResult> {
    return gitResultFromPayload(await this.#post("push", syncBody(path, options), options));
  }

  async pull(path: string, options: GitSyncOptions = {}): Promise<GitResult> {
    return gitResultFromPayload(await this.#post("pull", syncBody(path, options), options));
  }

  #post(tail: string, json: Record<string, unknown>, call: CallOptions): Promise<unknown> {
    return this.#transport.request("POST", `${this.#basePath}/${tail}`, {
      json,
      ...callArgs(call),
    });
  }
}
