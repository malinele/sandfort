"""Round 118 (lane C): the client documentation catches up with round 117.

Each pinned string is one whole sentence. The text is flattened first, so a re-wrapped line does
not break a test, but a reworded sentence does: reword it here in the same change.
Sources: B171 (webhook secret rotation in the READMEs and the connect guide), B172 (the Python
README names `snapshot_only`), B168 (the rotation types come from the root of the Python SDK),
B169 (the TypeScript README no longer says `showHidden` prints a secret).

The private pilot guide is not pinned here on purpose: B171 says it gets the rotation text only
after the hosted beta runs the route, and a test of the public tree must not read it.
"""

import re
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
GUIDE = ROOT / "docs" / "connect-guide.md"
PY_README = ROOT / "sdk" / "python" / "README.md"
TS_README = ROOT / "sdk" / "typescript" / "README.md"


def _flat(path: Path) -> str:
    return re.sub(r"\s+", " ", path.read_text(encoding="utf-8"))


PY_SNAPSHOT_ONLY = (
    "Pass `snapshot_only=True` to `create_sandbox` to have the server answer 404 `NOT_FOUND` "
    "when `snapshot` is a name that matches no snapshot visible to the key, instead of "
    "treating it as an image reference."
)
PY_ROOT_EXPORTS = (
    "`KeyRotationError` and `DependantKeysWarning`, which a key rotation or a revoke without "
    "cascade can raise or warn with, are exported from `sandfort_sdk`."
)
PY_ROTATE = (
    "`client.webhooks.rotate_secret(endpoint_id, expires_in_s=None)` (sync and async) replaces "
    "the signing secret and returns a `RotatedSecret` with `secret`, `endpoint` and "
    "`previous_secret_expires_at`."
)
PY_ROTATE_ONCE = (
    "The new secret is returned by the rotation only, it is kept out of every repr, and no "
    "later call returns it."
)
WINDOW = (
    "The old secret keeps signing next to the new one until `previous_secret_expires_at`, for "
    "`expires_in_s` seconds (0 to 604800, one day when left out, and 0 switches at once), and "
    "a second rotation inside the window ends the old secret at once."
)
PY_ROTATE_CONFLICT = (
    "A rotation that loses a race with another rotation of the same endpoint raises `Conflict` "
    "(409): send it again."
)
TS_ROTATE = (
    "`client.webhooks.rotateSecret(endpointId, { expiresInS })` replaces the signing secret and "
    "returns a `RotatedWebhookSecret` with `secret`, `endpoint` and `previousSecretExpiresAt`."
)
TS_ROTATE_ONCE = (
    "The new secret is readable as `result.secret` but not enumerable, the rotation is never "
    "resent after a failure, and no later call returns the secret."
)
TS_ROTATE_CONFLICT = (
    "A rotation that loses a race with another rotation of the same endpoint throws `Conflict` "
    "(409): send it again."
)
TS_SECRETS_INSPECT = (
    "`util.inspect` with `showHidden` and the `%o` format print the object without the secret "
    "as well, unless custom inspection is turned off with `customInspect: false`, so do not "
    "log with that option."
)
GUIDE_ROTATE = (
    "**Replacing a signing secret.** `sandfort webhook rotate-secret <endpoint-id> "
    "[--expires-in-s SECONDS]` calls `POST /v1/webhooks/<endpoint id>/rotate-secret`, which "
    "needs `webhooks:write` and a key without sandbox labels."
)
GUIDE_REFUSAL = (
    "The CLI refuses to rotate, before it sends any request, unless the new secret will be "
    "shown with the global `--json` and `--show-secret` or is thrown away on purpose with "
    "`--discard-secret`, because the server returns the new secret to the rotate call only."
)
GUIDE_SDK = (
    "In the SDKs the same call is `client.webhooks.rotate_secret(endpoint_id, "
    "expires_in_s=None)` in Python and `client.webhooks.rotateSecret(endpointId, { expiresInS })` "
    "in TypeScript."
)
GUIDE_AUDIT_ROW = (
    "| `webhook.secret_rotated` | A webhook signing secret is rotated (details: "
    "`expires_in_s`, `previous_secret_expires_at` and `replaced_window`, never a secret) |"
)
GUIDE_RECOVERY = (
    "A lost rotate answer is recovered by rotating again only while the receivers accept both "
    "secrets, since a second rotation inside the window ends the old secret at once."
)


def test_the_guide_describes_webhook_secret_rotation() -> None:
    text = _flat(GUIDE)

    for sentence in (GUIDE_ROTATE, GUIDE_REFUSAL, GUIDE_SDK, WINDOW, GUIDE_RECOVERY):
        assert sentence in text


def test_the_guide_audit_table_has_the_rotation_row() -> None:
    assert GUIDE_AUDIT_ROW in _flat(GUIDE)


def test_the_guide_cli_block_shows_both_ways_to_rotate() -> None:
    text = GUIDE.read_text(encoding="utf-8")

    assert "sandfort --json webhook rotate-secret <endpoint-id> --show-secret" in text
    assert "sandfort webhook rotate-secret <endpoint-id> --discard-secret" in text


def test_the_python_readme_describes_rotation_snapshot_only_and_the_exports() -> None:
    text = _flat(PY_README)

    for sentence in (
        PY_SNAPSHOT_ONLY,
        PY_ROOT_EXPORTS,
        PY_ROTATE,
        PY_ROTATE_ONCE,
        WINDOW,
        PY_ROTATE_CONFLICT,
    ):
        assert sentence in text


def test_the_typescript_readme_describes_rotation() -> None:
    text = _flat(TS_README)

    for sentence in (TS_ROTATE, TS_ROTATE_ONCE, WINDOW, TS_ROTATE_CONFLICT):
        assert sentence in text


def test_the_typescript_readme_no_longer_says_show_hidden_prints_a_secret() -> None:
    text = _flat(TS_README)

    assert "still shows it, so do not log with that" not in text
    assert TS_SECRETS_INSPECT in text


def test_the_readmes_name_the_cli_refusal() -> None:
    for path in (PY_README, TS_README):
        text = _flat(path)

        assert "`sandfort --json webhook rotate-secret <endpoint-id> --show-secret`" in text
        assert "`--discard-secret`" in text


def test_the_round_118_changelog_entries_state_only_what_the_code_does() -> None:
    changelog = (ROOT / "CHANGELOG.md").read_text(encoding="utf-8")
    start = changelog.index("#### Round 118 (after tag v0.1.0-beta.96)")
    end = changelog.index("#### Round 117", start)
    text = re.sub(r"\s+", " ", changelog[start:end])

    assert "a created webhook endpoint, a webhook rotate answer and a preview token" not in text
    assert "as they already were from the TypeScript entry point" not in text
    assert "`KeyRotationError` was already exported from the TypeScript entry point" in text
