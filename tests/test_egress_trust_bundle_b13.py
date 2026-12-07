"""B13-1e.1: the pure trust core (docs/credential-injection-design.md 4.3).

``sandfort.egress.trust_bundle`` names the six trust variables, the three system bundle paths
and builds the two files written into an ``egress_tls`` sandbox. No I/O, no X.509 parsing of
the (untrusted) image bundle. The image's own certificates stay first.
"""

import io
import tarfile

import pytest

from sandfort.egress import trust_bundle
from sandfort.egress.trust_bundle import (
    BUNDLE_SOURCE_PATHS,
    MAX_BUNDLE_BYTES,
    TRUST_ENV,
    TrustBundleError,
    build_bundle,
    trust_env,
    trust_tar,
)

CERT = b"-----BEGIN CERTIFICATE-----\nMIIBsystem\n-----END CERTIFICATE-----\n"
CA = b"-----BEGIN CERTIFICATE-----\nMIIBsandbox\n-----END CERTIFICATE-----\n"
KEY = b"-----BEGIN PRIVATE KEY-----\nMIIBkey\n-----END PRIVATE KEY-----\n"
BUNDLE_PATH = "/etc/sandfort/ca-bundle.pem"
CA_PATH = "/etc/sandfort/egress-ca.pem"


def test_the_six_names_and_both_paths_are_exact() -> None:
    assert dict(TRUST_ENV) == {
        "SSL_CERT_FILE": BUNDLE_PATH,
        "REQUESTS_CA_BUNDLE": BUNDLE_PATH,
        "CURL_CA_BUNDLE": BUNDLE_PATH,
        "PIP_CERT": BUNDLE_PATH,
        "GIT_SSL_CAINFO": BUNDLE_PATH,
        "NODE_EXTRA_CA_CERTS": CA_PATH,
    }
    assert len(TRUST_ENV) == 6


def test_trust_env_returns_an_independent_copy() -> None:
    first = trust_env()
    first["SSL_CERT_FILE"] = "/elsewhere"
    first["EXTRA"] = "x"

    assert trust_env() == dict(TRUST_ENV)
    assert trust_env()["SSL_CERT_FILE"] == BUNDLE_PATH


def test_the_source_paths_follow_the_design_order() -> None:
    assert BUNDLE_SOURCE_PATHS == (
        "/etc/ssl/certs/ca-certificates.crt",
        "/etc/pki/tls/certs/ca-bundle.crt",
        "/etc/ssl/cert.pem",
    )


def test_the_size_cap_is_4_mib() -> None:
    assert MAX_BUNDLE_BYTES == 4 * 1024 * 1024


# ---- build_bundle ---------------------------------------------------------------------------


def test_build_bundle_keeps_the_system_certs_first_and_adds_one_newline() -> None:
    assert build_bundle(CERT, CA) == CERT + b"\n" + CA


def test_build_bundle_adds_the_separator_even_without_a_trailing_newline() -> None:
    system = CERT.rstrip(b"\n")

    result = build_bundle(system, CA)

    assert result == system + b"\n" + CA
    assert result.startswith(system)
    assert result.endswith(CA)


@pytest.mark.parametrize("system", [b"", b"   \n\t\n"])
def test_build_bundle_refuses_an_empty_system_bundle(system: bytes) -> None:
    with pytest.raises(TrustBundleError):
        build_bundle(system, CA)


def test_build_bundle_refuses_a_system_bundle_without_a_certificate_block() -> None:
    with pytest.raises(TrustBundleError):
        build_bundle(b"this is not PEM\n", CA)
    with pytest.raises(TrustBundleError):
        build_bundle(b"-----BEGIN CERTIFICATE REQUEST-----\nx\n", CA)


def test_build_bundle_refuses_a_private_key_in_either_input() -> None:
    with pytest.raises(TrustBundleError):
        build_bundle(CERT + KEY, CA)
    with pytest.raises(TrustBundleError):
        build_bundle(CERT, CA + KEY)
    with pytest.raises(TrustBundleError):
        build_bundle(CERT + b"-----BEGIN RSA PRIVATE KEY-----\nx\n", CA)
    with pytest.raises(TrustBundleError):
        build_bundle(CERT + b"-----BEGIN ENCRYPTED PRIVATE KEY-----\nx\n", CA)


def test_build_bundle_refuses_an_over_cap_system_bundle() -> None:
    filler = b"A" * (MAX_BUNDLE_BYTES - len(CERT) + 1)

    with pytest.raises(TrustBundleError):
        build_bundle(CERT + filler, CA)


def test_build_bundle_refuses_a_result_over_the_cap() -> None:
    system = CERT + b"A" * (MAX_BUNDLE_BYTES - len(CERT) - 1)

    with pytest.raises(TrustBundleError):
        build_bundle(system, CA)


def test_build_bundle_accepts_input_exactly_at_the_cap() -> None:
    system = CERT + b"A" * (MAX_BUNDLE_BYTES - len(CERT) - len(CA) - 1)

    assert len(build_bundle(system, CA)) == MAX_BUNDLE_BYTES


def test_build_bundle_refuses_an_empty_or_non_pem_ca() -> None:
    with pytest.raises(TrustBundleError):
        build_bundle(CERT, b"")
    with pytest.raises(TrustBundleError):
        build_bundle(CERT, b"not pem")


def test_build_bundle_errors_name_no_content() -> None:
    secret_marker = b"SECRET-MARKER-DO-NOT-ECHO"
    with pytest.raises(TrustBundleError) as raised:
        build_bundle(CERT + KEY + secret_marker, CA)
    assert "SECRET-MARKER" not in f"{raised.value!s}{raised.value!r}"


def test_the_error_is_a_value_error() -> None:
    assert issubclass(TrustBundleError, ValueError)


# ---- trust_tar ------------------------------------------------------------------------------


def members(archive: bytes) -> dict[str, tarfile.TarInfo]:
    with tarfile.open(fileobj=io.BytesIO(archive), mode="r") as tar:
        return {member.name: member for member in tar.getmembers()}


def contents(archive: bytes) -> dict[str, bytes]:
    out: dict[str, bytes] = {}
    with tarfile.open(fileobj=io.BytesIO(archive), mode="r") as tar:
        for member in tar.getmembers():
            if member.isfile():
                handle = tar.extractfile(member)
                assert handle is not None
                out[member.name] = handle.read()
    return out


def test_trust_tar_names_modes_and_owner() -> None:
    archive = trust_tar(build_bundle(CERT, CA), CA)

    found = members(archive)
    assert list(found) == ["sandfort", "sandfort/ca-bundle.pem", "sandfort/egress-ca.pem"]
    directory = found["sandfort"]
    assert directory.isdir()
    assert directory.mode == 0o755
    for name in ("sandfort/ca-bundle.pem", "sandfort/egress-ca.pem"):
        assert found[name].isfile()
        assert found[name].mode == 0o644
    for member in found.values():
        assert member.uid == 0
        assert member.gid == 0
        assert member.mtime == 0


def test_trust_tar_names_are_relative_to_etc_without_traversal() -> None:
    for name in members(trust_tar(build_bundle(CERT, CA), CA)):
        assert not name.startswith("/")
        assert ".." not in name.split("/")
        assert not name.startswith("etc")


def test_trust_tar_holds_the_bundle_and_the_bare_ca() -> None:
    bundle = build_bundle(CERT, CA)

    found = contents(trust_tar(bundle, CA))

    assert found == {"sandfort/ca-bundle.pem": bundle, "sandfort/egress-ca.pem": CA}


def test_trust_tar_is_deterministic() -> None:
    bundle = build_bundle(CERT, CA)
    assert trust_tar(bundle, CA) == trust_tar(bundle, CA)


def test_no_private_key_bytes_appear_anywhere() -> None:
    archive = trust_tar(build_bundle(CERT, CA), CA)
    assert b"PRIVATE KEY" not in archive
    with pytest.raises(TrustBundleError):
        trust_tar(CERT + KEY, CA)
    with pytest.raises(TrustBundleError):
        trust_tar(build_bundle(CERT, CA), CA + KEY)


def test_trust_tar_refuses_empty_input() -> None:
    with pytest.raises(TrustBundleError):
        trust_tar(b"", CA)
    with pytest.raises(TrustBundleError):
        trust_tar(build_bundle(CERT, CA), b"")


def test_trust_tar_refuses_an_over_cap_bundle() -> None:
    with pytest.raises(TrustBundleError):
        trust_tar(CERT + b"A" * MAX_BUNDLE_BYTES, CA)


def test_the_module_docstring_states_the_no_parsing_rule() -> None:
    assert "X.509" in (trust_bundle.__doc__ or "")
