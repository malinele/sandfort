"""Round 110, B68: the askpass helper answers only git's exact prompt, paths compare exactly.

Split out of ``tests/test_toolbox_git_r58.py`` to keep that file under 400 lines. The
helper script runs under ``sh``, and the real-git probe skips when git is missing.
"""

import os
import shutil
import subprocess
from pathlib import Path
from typing import Any

import pytest

from sandfort.api.schemas.toolbox_git import GitCredential
from sandfort.errors import Unprocessable
from sandfort.toolbox.git import HARDENING_OVERRIDES, ISOLATED_CONFIG_ENV, credential_overrides
from sandfort.toolbox.git_credentials import render_askpass, require_same_target
from test_toolbox_git import TOKEN, URL, run_askpass

# --- path compares exactly (B68) ----------------------------------------------------------


@pytest.mark.parametrize(
    "resolved",
    [
        "https://git.example.test/ACME/app.git",
        "https://git.example.test/acme/app",
        "https://git.example.test/acme/app.git/",
    ],
)
def test_same_target_compares_the_path_exactly(resolved: str) -> None:
    with pytest.raises(Unprocessable) as caught:
        require_same_target(resolved, URL)
    assert caught.value.details == {"field": "remote_url"}


# --- askpass exact match (B68) -----------------------------------------------------------

ASKPASS_CREDENTIAL = GitCredential(username="u", token=TOKEN)


@pytest.mark.parametrize(
    "prompt",
    [
        "Password for 'https://a@github.com'@evil.example': ",
        "Password for 'https://github.com'x@evil.example': ",
        "Password for 'https://other@github.com': ",
        "Password for 'https://u@github.com': trailing",
        "Password for 'https://u@github.com/acme/r.git': ",
        "Password for 'https://github.com': ",  # B98: the bound path is part of the prompt
        "Password for 'https://u@github.com/x/y': ",
    ],
)
def test_askpass_refuses_a_prompt_that_only_contains_the_host(tmp_path: Path, prompt: str) -> None:
    completed = run_askpass(tmp_path, ASKPASS_CREDENTIAL, "https://github.com/x", prompt)

    assert completed.returncode != 0
    assert completed.stdout == b""


@pytest.mark.parametrize(
    "prompt",
    ["Password for 'https://github.com/x': ", "Password for 'https://u@github.com/x': "],
)
def test_askpass_answers_the_exact_prompts(tmp_path: Path, prompt: str) -> None:
    completed = run_askpass(tmp_path, ASKPASS_CREDENTIAL, "https://github.com/x", prompt)

    assert completed.returncode == 0
    assert completed.stdout.decode() == TOKEN + "\n"


def test_askpass_answers_the_username_written_in_a_clone_url(tmp_path: Path) -> None:
    url = "https://b%40ob@github.com/x.git"

    answered = run_askpass(
        tmp_path, ASKPASS_CREDENTIAL, url, "Password for 'https://b@ob@github.com/x.git': "
    )
    other = run_askpass(
        tmp_path, ASKPASS_CREDENTIAL, url, "Password for 'https://bob@github.com/x.git': "
    )

    assert answered.stdout.decode() == TOKEN + "\n"
    assert other.returncode != 0
    assert other.stdout == b""


def _git(env: dict[str, str], *args: str, stdin: str | None = None) -> Any:
    return subprocess.run(
        ["git", *args], env=env, input=stdin, capture_output=True, text=True, check=False
    )


def test_real_git_case_changed_origin_and_planted_insteadof_get_no_token(tmp_path: Path) -> None:
    if shutil.which("git") is None or shutil.which("sh") is None:
        pytest.skip("no git or sh on this host")
    env = {
        "PATH": os.environ["PATH"],
        "HOME": str(tmp_path),
        **ISOLATED_CONFIG_ENV,
        "GIT_TERMINAL_PROMPT": "0",
    }
    repo = str(tmp_path / "r")
    bound_url = "https://github.com/acme/r.git"
    assert _git(env, "init", "-q", repo).returncode == 0
    _git(env, "-C", repo, "config", "remote.origin.url", "https://GitHub.com/acme/r.git")
    planted = "url.https://a%40github.com%27@evil.example/.insteadOf"
    _git(env, "-C", repo, "config", planted, "https://github.com/acme/")

    lookup = _git(env, "-C", repo, *HARDENING_OVERRIDES, "remote", "get-url", "--push", "origin")
    require_same_target(lookup.stdout.strip(), bound_url)  # the check alone does not stop it
    overrides = credential_overrides(bound_url, "u")
    rewritten = _git(env, "-C", repo, *overrides, "ls-remote", "--get-url", bound_url)
    assert "evil.example" in rewritten.stdout
    helper = tmp_path / "askpass"
    helper.write_bytes(render_askpass(ASKPASS_CREDENTIAL, bound_url))
    helper.chmod(0o700)

    filled = _git(
        {**env, "GIT_ASKPASS": str(helper)},
        "-C",
        repo,
        *overrides,
        "credential",
        "fill",
        stdin=f"url={rewritten.stdout.strip()}\n\n",
    )

    assert TOKEN not in filled.stdout
    assert filled.returncode != 0
