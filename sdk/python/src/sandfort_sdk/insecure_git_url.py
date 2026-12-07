"""Warn when a git credential is sent over plain http to a host that is not loopback.

B74 phase 1: ``allow_insecure_http=True`` on ``clone``, ``push`` and ``pull`` declares the
choice and silences the warning. The server logs the same condition and a later release
refuses it with 422 unless the flag is set. Nothing is refused here, the call still runs.
"""

import warnings

from sandfort_sdk.insecure_url import insecure_host


class InsecureGitUrlWarning(UserWarning):
    """A git call sends a credential to an ``http://`` url whose host is not loopback, so the
    token travels in clear text. Use ``https://``, or pass ``allow_insecure_http=True`` for a
    trusted private network. A later release refuses the call without that flag."""


def warn_if_insecure_git_url(
    url: str | None, *, has_credential: bool, allow_insecure_http: bool, stacklevel: int
) -> None:
    """Emit :class:`InsecureGitUrlWarning` for a credentialed ``http://`` url to a remote host.

    ``stacklevel`` counts from this function (1) up to the frame the warning should name.
    The message carries the host only, never userinfo or the token.
    """
    if not has_credential or url is None or allow_insecure_http:
        return
    host = insecure_host(url)
    if host is None:
        return
    warnings.warn(
        f"git url uses http:// for host {host!r}, so the credential is sent in clear text. "
        "Use https://, or pass allow_insecure_http=True if the network is private and "
        "trusted. A later release will refuse an http:// url to a remote host unless "
        "allow_insecure_http=True is passed.",
        InsecureGitUrlWarning,
        stacklevel=stacklevel,
    )
