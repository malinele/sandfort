"""The fake driver's read-only image layer: one CA bundle, as a debian or alpine image ships it.

Fake instances start with an empty filesystem, but the egress TLS install (B13 phase 1e) reads
the image's own CA bundle before it starts a container. This layer answers an exact-path archive
read of ``FAKE_CA_BUNDLE_PATH`` with ``FAKE_SYSTEM_PEM`` when the instance holds no file there.
It never shows up in a directory listing, an archive of a parent directory or an exec, and a
committed image does not copy it (it is image content, not a container write). An image whose
name contains ``NO_CA_BUNDLE_MARK`` has no bundle, like a plain ``debian:*-slim`` without the
``ca-certificates`` package.
"""

FAKE_CA_BUNDLE_PATH = "/etc/ssl/certs/ca-certificates.crt"
NO_CA_BUNDLE_MARK = "no-ca-bundle"
# A self-signed P-256 test root ("Fake Image Root CA", 2026 to 2046). Its key was discarded.
FAKE_SYSTEM_PEM = b"""-----BEGIN CERTIFICATE-----
MIIBOjCB4qADAgECAgEBMAoGCCqGSM49BAMCMB0xGzAZBgNVBAMMEkZha2UgSW1h
Z2UgUm9vdCBDQTAeFw0yNjAxMDEwMDAwMDBaFw00NjAxMDEwMDAwMDBaMB0xGzAZ
BgNVBAMMEkZha2UgSW1hZ2UgUm9vdCBDQTBZMBMGByqGSM49AgEGCCqGSM49AwEH
A0IABOk3Qif9yFkaXAavfr8RnmgGNtcuvScSxBNjV15G9PV4x8MmFQMCvNN0QsPu
ceny5Ub6Xq9s5Ww+djBmVa0DjfGjEzARMA8GA1UdEwEB/wQFMAMBAf8wCgYIKoZI
zj0EAwIDRwAwRAIgF+/X2gVsMIlD3mBqIv6orrS56gG4PI3d3KDiZcuXeWwCIGfj
sw93Er05/BXU0tbbykp4F+oPpLLsqm3qYEKRPeet
-----END CERTIFICATE-----
"""


def image_layer(image: str, path: str) -> dict[str, bytes]:
    """``{path: content}`` for an exact read the image layer answers, else empty."""
    if path != FAKE_CA_BUNDLE_PATH or NO_CA_BUNDLE_MARK in image:
        return {}
    return {path: FAKE_SYSTEM_PEM}
