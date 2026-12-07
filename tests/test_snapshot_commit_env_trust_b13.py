"""B13-1e.1: a snapshot commit keeps working trust for the six trust variables.

An empty ``SSL_CERT_FILE`` makes OpenSSL clients and git drop their default store, so a trust key
the container added is stored with its platform path, not blank. The driver keeps its own copy of
the key list (drivers do not import the egress package), pinned equal by a test.
"""

from sandfort.drivers.docker import commit_env as driver_commit_env
from sandfort.drivers.docker.commit_env import TRUST_KEYS, commit_env
from sandfort.egress.trust_bundle import TRUST_ENV

BUNDLE_PATH = "/etc/sandfort/ca-bundle.pem"
CA_PATH = "/etc/sandfort/egress-ca.pem"


def test_an_added_trust_key_gets_the_platform_path() -> None:
    result = commit_env(["PATH=/bin"], ["PATH=/bin", f"SSL_CERT_FILE={BUNDLE_PATH}"])

    assert result == ["PATH=/bin", f"SSL_CERT_FILE={BUNDLE_PATH}"]


def test_each_of_the_six_added_trust_keys_gets_its_own_path() -> None:
    container = [f"{key}={path}" for key, path in TRUST_ENV.items()]

    result = commit_env([], container)

    assert result == [f"{key}={path}" for key, path in TRUST_ENV.items()]
    assert result[-1] == f"NODE_EXTRA_CA_CERTS={CA_PATH}"


def test_an_added_non_trust_key_is_still_blank() -> None:
    result = commit_env(["PATH=/bin"], ["PATH=/bin", "MY_TOKEN=secret", "SSL_CERT_DIR=/x"])

    assert result == ["PATH=/bin", "MY_TOKEN=", "SSL_CERT_DIR="]


def test_a_trust_key_the_base_image_defines_keeps_the_base_value() -> None:
    base = ["SSL_CERT_FILE=/etc/ssl/certs/image.pem"]
    container = [f"SSL_CERT_FILE={BUNDLE_PATH}", f"PIP_CERT={BUNDLE_PATH}"]

    result = commit_env(base, container)

    assert result == ["SSL_CERT_FILE=/etc/ssl/certs/image.pem", f"PIP_CERT={BUNDLE_PATH}"]


def test_a_user_chosen_trust_value_is_blanked_not_pointed_at_the_platform_file() -> None:
    # A plain sandbox has no /etc/sandfort/ca-bundle.pem: a path there would break requests and pip.
    container = [f"{key}=/tmp/user-chosen.pem" for key in TRUST_ENV]

    result = commit_env([], container)

    assert result == [f"{key}=" for key in TRUST_ENV]
    assert "user-chosen" not in "".join(result)


def test_a_blank_or_wrong_path_trust_value_is_blanked() -> None:
    result = commit_env([], ["SSL_CERT_FILE=", f"NODE_EXTRA_CA_CERTS={BUNDLE_PATH}"])

    assert result == ["SSL_CERT_FILE=", "NODE_EXTRA_CA_CERTS="]


def test_a_value_that_only_ends_or_contains_the_platform_path_is_blanked() -> None:
    result = commit_env([], [f"SSL_CERT_FILE=/other{BUNDLE_PATH}", f"PIP_CERT={BUNDLE_PATH}x"])

    assert result == ["SSL_CERT_FILE=", "PIP_CERT="]


def test_the_driver_trust_keys_equal_the_egress_trust_env() -> None:
    assert dict(TRUST_KEYS) == dict(TRUST_ENV)


def test_the_docstring_no_longer_says_every_added_key_is_blank() -> None:
    doc = driver_commit_env.__doc__ or ""
    assert "trust" in doc
    assert "platform path" in doc
