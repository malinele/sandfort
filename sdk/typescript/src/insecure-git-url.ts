/**
 * Warns when a git call sends a credential over plain http to a host that is not loopback
 * (B74 phase 1). `allowInsecureHttp: true` declares the choice and keeps the call quiet. The
 * call still runs, and a later release refuses it without the flag. A `process.on("warning")`
 * listener that filters on the warning name, or
 * `node --disable-warning=SANDFORT_INSECURE_GIT_URL`, also silences it for now.
 */

import { insecureHost } from "./insecure-url.js";

export const INSECURE_GIT_URL_WARNING = "InsecureGitUrlWarning";
export const INSECURE_GIT_URL_CODE = "SANDFORT_INSECURE_GIT_URL";

/**
 * Emit `InsecureGitUrlWarning` for a credentialed `http://` url to a remote host, unless
 * `allowInsecureHttp` is true. The message names the host only, never userinfo or the token.
 */
export function warnIfInsecureGitUrl(
  url: string | undefined,
  hasCredential: boolean,
  allowInsecureHttp: boolean,
): void {
  if (!hasCredential || url === undefined || allowInsecureHttp) return;
  const host = insecureHost(url);
  if (host === null) return;
  // Browsers have no process, the warning is a Node feature.
  if (typeof process === "undefined") return;
  process.emitWarning(
    `git url uses http:// for host '${host}', so the credential is sent in clear text. ` +
      "Use https://, or pass allowInsecureHttp: true if the network is private and trusted. " +
      "A later release will refuse an http:// url to a remote host unless " +
      "allowInsecureHttp is true.",
    { type: INSECURE_GIT_URL_WARNING, code: INSECURE_GIT_URL_CODE },
  );
}
