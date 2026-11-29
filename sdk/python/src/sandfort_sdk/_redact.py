"""Masking of one secret token (raw and url-encoded) and of any ``...token=`` url parameter."""

import re
from urllib.parse import quote, quote_plus

REDACTED = "***"
# A query or fragment parameter whose name holds "token", such as `?token=` or `#x_token=`.
_TOKEN_PARAM = re.compile(r"(?P<key>[?&#][\w.-]*token[\w.-]*=)[^&#\s]*")


def redact_token(text: str, token: str) -> str:
    """``text`` with ``token`` (raw and url-encoded) and every ``token`` url parameter masked."""
    for secret in (token, quote_plus(token), quote(token, safe="")):
        if secret:
            text = text.replace(secret, REDACTED)
    return _TOKEN_PARAM.sub(lambda match: f"{match['key']}{REDACTED}", text)
