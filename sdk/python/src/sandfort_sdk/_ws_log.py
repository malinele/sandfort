"""Logger handed to the websocket client so a connect token never reaches a log record."""

import logging
from typing import Any

from sandfort_sdk._redact import redact_token

WEBSOCKETS_LOGGER = "websockets.client"


class TokenRedactingLogger(logging.LoggerAdapter):  # type: ignore[type-arg]
    """``websockets.client`` logger that masks one connect token in every message.

    The websockets client logs the handshake request line, which carries ``?token=``, at DEBUG.
    The message is formatted here, masked, then logged as a single ``%s`` argument.
    """

    def __init__(self, token: str) -> None:
        super().__init__(logging.getLogger(WEBSOCKETS_LOGGER), {})
        self._token = token

    def __repr__(self) -> str:
        return f"TokenRedactingLogger({self.logger.name!r})"

    def log(self, level: int, msg: object, *args: Any, **kwargs: Any) -> None:
        if not self.isEnabledFor(level):
            return
        try:
            text = str(msg) % args if args else str(msg)
        except (TypeError, ValueError):
            text = f"{msg} {args}"
        self.logger.log(level, "%s", redact_token(text, self._token), **kwargs)
