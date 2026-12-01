"""Round 113 review: the askpass helper also answers the bound repository's Git LFS prompts.

``credential.useHttpPath=true`` (B98) puts the path in every prompt. git-lfs, which runs as
the smudge filter during a pull, asks for the credential of its API endpoint, the remote url
plus ``/info/lfs`` (``.git/info/lfs`` when the remote has no ``.git`` suffix). That endpoint
belongs to the same repository, so the helper answers it and nothing else.
"""

import pytest

from sandfort.api.schemas.toolbox_git import GitCredential
from test_toolbox_git import TOKEN, URL, USERNAME, run_askpass

CREDENTIAL = GitCredential(username=USERNAME, token=TOKEN)
HOST = "https://git.example.test"


@pytest.mark.parametrize(
    ("url", "prompt"),
    [
        (URL, f"Password for '{HOST}/acme/app.git/info/lfs': "),
        (URL, f"Password for '{HOST.replace('//', f'//{USERNAME}@')}/acme/app.git/info/lfs': "),
        (f"{HOST}/acme/app", f"Password for '{HOST}/acme/app.git/info/lfs': "),
        (f"{HOST}/acme/app", f"Password for '{HOST}/acme/app/info/lfs': "),
        (f"{HOST}/acme/app/", f"Password for '{HOST}/acme/app.git/info/lfs': "),
    ],
)
def test_askpass_answers_the_same_repository_lfs_endpoint(
    tmp_path: object, url: str, prompt: str
) -> None:
    completed = run_askpass(tmp_path, CREDENTIAL, url, prompt)  # type: ignore[arg-type]

    assert completed.returncode == 0
    assert completed.stdout.decode() == TOKEN + "\n"


@pytest.mark.parametrize(
    "prompt",
    [
        f"Password for '{HOST}/acme/other.git/info/lfs': ",
        f"Password for '{HOST}/acme/app.git/info/lfs/objects': ",
        f"Password for '{HOST}/acme/app.git/info/lfs?x=1': ",
        f"Password for '{HOST}/info/lfs': ",
        f"Password for '{HOST}/acme/app/info/lfs': ",
        "Password for 'https://evil.example.test/acme/app.git/info/lfs': ",
        f"Username for '{HOST}/acme/app.git/info/lfs': ",
        f"Password for '{HOST}/acme/app.git.git/info/lfs': ",
    ],
)
def test_askpass_refuses_other_lfs_like_prompts(tmp_path: object, prompt: str) -> None:
    completed = run_askpass(tmp_path, CREDENTIAL, URL, prompt)  # type: ignore[arg-type]

    assert completed.returncode != 0
    assert completed.stdout == b""


@pytest.mark.parametrize("suffix", ["?x=1", "#f"], ids=["query", "fragment"])
def test_a_bound_url_with_a_query_or_fragment_has_no_lfs_endpoint(
    tmp_path: object, suffix: str
) -> None:
    url = f"{HOST}/acme/app.git{suffix}"
    own = f"Password for '{HOST}/acme/app.git{suffix}': "
    assert run_askpass(tmp_path, CREDENTIAL, url, own).returncode == 0  # type: ignore[arg-type]
    for prompt in (
        f"Password for '{HOST}/acme/app.git/info/lfs': ",
        f"Password for '{HOST}/acme/app.git/info/lfs{suffix}': ",
        f"Password for '{HOST}/acme/app.git{suffix}/info/lfs': ",
    ):
        completed = run_askpass(tmp_path, CREDENTIAL, url, prompt)  # type: ignore[arg-type]
        assert completed.returncode != 0, prompt
        assert completed.stdout == b""


@pytest.mark.parametrize("suffix", ["?x=1", "#f"], ids=["query", "fragment"])
def test_a_bound_url_without_dot_git_and_a_query_or_fragment_has_no_lfs_endpoint(
    tmp_path: object, suffix: str
) -> None:
    url = f"{HOST}/acme/app{suffix}"
    for prompt in (
        f"Password for '{HOST}/acme/app/info/lfs': ",
        f"Password for '{HOST}/acme/app.git/info/lfs': ",
    ):
        completed = run_askpass(tmp_path, CREDENTIAL, url, prompt)  # type: ignore[arg-type]
        assert completed.returncode != 0, prompt
        assert completed.stdout == b""


# Git decodes percent escapes in the path it prints (checked on git 2.39): the url
# ``/acme/r%20x.git`` shows ``acme/r x.git``, and its LFS endpoint ``acme/r x.git/info/lfs``.
@pytest.mark.parametrize(
    ("url", "prompt"),
    [
        (f"{HOST}/acme/r%20x.git", f"Password for '{HOST}/acme/r x.git': "),
        (f"{HOST}/acme/r%20x.git", f"Password for '{HOST}/acme/r x.git/info/lfs': "),
        (f"{HOST}/acme/r%20x", f"Password for '{HOST}/acme/r x': "),
        (f"{HOST}/acme/r%20x", f"Password for '{HOST}/acme/r x/info/lfs': "),
        (f"{HOST}/acme/r%20x", f"Password for '{HOST}/acme/r x.git/info/lfs': "),
    ],
)
def test_askpass_answers_the_decoded_path_of_a_percent_encoded_url(
    tmp_path: object, url: str, prompt: str
) -> None:
    completed = run_askpass(tmp_path, CREDENTIAL, url, prompt)  # type: ignore[arg-type]

    assert completed.returncode == 0
    assert completed.stdout.decode() == TOKEN + "\n"


@pytest.mark.parametrize(
    "prompt",
    [
        f"Password for '{HOST}/acme/r%20x.git': ",
        f"Password for '{HOST}/acme/r%20x.git/info/lfs': ",
        f"Password for '{HOST}/acme/rx.git/info/lfs': ",
        f"Password for '{HOST}/acme/r x.git/info/lfs/objects': ",
    ],
)
def test_askpass_refuses_the_encoded_or_other_forms_of_an_encoded_url(
    tmp_path: object, prompt: str
) -> None:
    completed = run_askpass(tmp_path, CREDENTIAL, f"{HOST}/acme/r%20x.git", prompt)  # type: ignore[arg-type]

    assert completed.returncode != 0
    assert completed.stdout == b""
