"""Round 113 (B105): docs/security.md rotates a key from another admin key, like the connect guide.

``docs/connect-guide.md`` (round 110) says to mint the replacement with an admin key that is
not the old key, because a ``revoke --cascade`` of the old id, which also runs for an already
revoked key, kills every key the old key minted. The security page used to say the opposite:
"Rotate by minting the new key with the old one". The sentences are pinned here.
"""

from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
START = "**Key rotation and cascade.**"
END = "**Child expiry bound.**"


def _section() -> str:
    text = (ROOT / "docs" / "security.md").read_text(encoding="utf-8")
    return " ".join(text.split(START, 1)[1].split(END, 1)[0].split())


def test_security_rotation_mints_from_another_admin_key() -> None:
    section = _section()

    assert "Rotate by minting the new key with the old one" not in section
    assert "with an admin key that is not the old key" in section
    assert "without cascade; the new key survives" in section


def test_security_rotation_says_a_later_cascade_kills_a_replacement_minted_by_the_old_key() -> None:
    section = _section()

    assert "A replacement minted by the old key dies if anyone later runs" in section
    assert "`revoke --cascade` on the old id" in section
    assert "the cascade also runs for a key that is already revoked" in section
