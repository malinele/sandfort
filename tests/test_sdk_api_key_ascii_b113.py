"""B113: a non-ASCII api_key is refused at construction, without echoing the key."""

import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "sdk" / "python" / "src"))
sys.path.insert(0, str(ROOT / "cli" / "src"))

import pytest  # noqa: E402
import typer  # noqa: E402
from sandfort_cli.config import check_configured_key  # noqa: E402
from sandfort_sdk import AsyncClient, Client  # noqa: E402

KEY = "sf_abc–def"


@pytest.mark.parametrize("factory", [Client, AsyncClient])
def test_non_ascii_key_is_refused_without_echo(factory) -> None:
    with pytest.raises(ValueError) as info:
        factory("https://sandfort.test", KEY)
    text = str(info.value)
    assert "–" not in text and "sf_abc" not in text and "def" not in text
    assert "non-ASCII" in text


@pytest.mark.parametrize("factory", [Client, AsyncClient])
def test_ascii_key_constructs(factory) -> None:
    factory("https://sandfort.test", "sf_abc-def")


def test_cli_login_refuses_the_same_key() -> None:
    with pytest.raises(typer.BadParameter):
        check_configured_key(KEY, "--api-key")
