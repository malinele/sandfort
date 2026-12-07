"""The rate limit bucket key of a connection peer address (B152, B174).

One function shared by the ``GET /console`` bucket and the sign-on exchange limiter, so both
treat one host as one bucket whatever address inside its routed prefix it connects from.
"""

import ipaddress

IPV6_BUCKET_PREFIX = 64  # one routed /64 is one host for the bucket, a /128 each would be free

# RFC 6052 well-known translation prefix: the IPv4 address is its last 32 bits.
_NAT64_WELL_KNOWN = ipaddress.IPv6Network("64:ff9b::/96")
# RFC 8215 local-use translation prefix: the operator picks the prefix length and with it where
# the IPv4 address sits, so the address cannot be read back and the exact address is the key.
_NAT64_LOCAL_USE = ipaddress.IPv6Network("64:ff9b:1::/48")
_LOW_32_BITS = 0xFFFFFFFF


def _embedded_ipv4(address: ipaddress.IPv6Address) -> ipaddress.IPv4Address | None:
    """The IPv4 address a translated or tunnelled IPv6 address carries, when it is readable."""
    if address.ipv4_mapped is not None:
        return address.ipv4_mapped
    if address.sixtofour is not None:
        return address.sixtofour
    if address.teredo is not None:
        return address.teredo[1]
    if address in _NAT64_WELL_KNOWN:
        return ipaddress.IPv4Address(int(address) & _LOW_32_BITS)
    return None


def peer_bucket_key(host: str) -> str:
    """The bucket key of a peer address: an IPv6 address counts as its /64, IPv4 as itself.

    A host with a routed /64 owns 2**64 addresses, so a bucket per exact address would give it
    a fresh burst per request. An IPv6 address that carries an IPv4 address (IPv4-mapped, 6to4,
    Teredo, the NAT64 well-known prefix) counts as that IPv4 address, because a /64 key would
    put every translated client in one bucket and give one 6to4 host a bucket per subnet. An
    address in the local-use translation prefix keeps its exact text. A text that is not an
    address (a test client) keeps its own text, and a peer that is missing altogether never
    reaches this function.
    """
    try:
        address = ipaddress.ip_address(host)
    except ValueError:
        return host
    if isinstance(address, ipaddress.IPv6Address):
        embedded = _embedded_ipv4(address)
        if embedded is not None:
            return str(embedded)
        if address in _NAT64_LOCAL_USE:
            return str(address)
        return str(ipaddress.IPv6Network((address, IPV6_BUCKET_PREFIX), strict=False))
    return str(address)
