"""Hiddify sing-box helpers for the account-owned TrustTunnel profile."""

import base64
import json
from urllib.parse import urlsplit


class UnsupportedTrustTunnelProfile(ValueError):
    """The TrustTunnel link contains settings we cannot preserve in sing-box JSON."""


_LINK_TO_SINGBOX_TYPE = {
    "vmess": "vmess",
    "vless": "vless",
    "trojan": "trojan",
    "ss": "shadowsocks",
    "shadowsocks": "shadowsocks",
    "hysteria": "hysteria2",
    "hysteria2": "hysteria2",
    "hy2": "hysteria2",
    "wg": "wireguard",
    "wireguard": "wireguard",
}


def ensure_hiddify_protocols_preserved(links: str | bytes, config: dict) -> None:
    """Fail closed if the sing-box output would drop any active share-link protocol."""
    if isinstance(links, bytes):
        links = links.decode("utf-8")
    if not isinstance(config, dict):
        raise TypeError("Invalid sing-box profile")
    expected: dict[str, int] = {}
    for line in links.splitlines():
        value = line.strip()
        if not value or value.startswith(("#", "//")):
            continue
        scheme = urlsplit(value).scheme.lower()
        while scheme.startswith(("x", "s")) and scheme[1:] in _LINK_TO_SINGBOX_TYPE:
            scheme = scheme[1:]
        protocol = _LINK_TO_SINGBOX_TYPE.get(scheme)
        if protocol is None:
            raise UnsupportedTrustTunnelProfile("An active protocol cannot be represented in Hiddify sing-box JSON")
        expected[protocol] = expected.get(protocol, 0) + 1

    available: dict[str, int] = {}
    for key in ("outbounds", "endpoints"):
        section = config.get(key, [])
        if not isinstance(section, list):
            raise TypeError("Invalid sing-box profile")
        for item in section:
            if isinstance(item, dict) and item.get("type"):
                protocol = item["type"]
                available[protocol] = available.get(protocol, 0) + 1
    if any(available.get(protocol, 0) < count for protocol, count in expected.items()):
        raise UnsupportedTrustTunnelProfile("The generated Hiddify profile omitted an active protocol")


def _read_varint(data: bytes, offset: int) -> tuple[int, int]:
    if offset >= len(data):
        raise ValueError("Truncated TrustTunnel deep link")
    first = data[offset]
    size = 1 << (first >> 6)
    if offset + size > len(data):
        raise ValueError("Truncated TrustTunnel deep link")
    value = first & 0x3F
    for byte in data[offset + 1 : offset + size]:
        value = (value << 8) | byte
    return value, offset + size


def _decode_fields(deeplink: str) -> dict[int, list[bytes]]:
    parsed = urlsplit(deeplink)
    if parsed.scheme != "tt" or not parsed.query or parsed.fragment:
        raise ValueError("Invalid TrustTunnel deep link")
    encoded = parsed.query
    if len(encoded) > 12_000:
        raise ValueError("TrustTunnel deep link is too large")
    try:
        payload = base64.b64decode(encoded + "=" * (-len(encoded) % 4), altchars=b"-_", validate=True)
    except (ValueError, base64.binascii.Error) as exc:
        raise ValueError("Invalid TrustTunnel deep link") from exc

    fields: dict[int, list[bytes]] = {}
    offset = 0
    while offset < len(payload):
        tag, offset = _read_varint(payload, offset)
        length, offset = _read_varint(payload, offset)
        end = offset + length
        if end > len(payload):
            raise ValueError("Truncated TrustTunnel deep link field")
        value = payload[offset:end]
        offset = end
        if tag == 2:
            fields.setdefault(tag, []).append(value)
        else:
            fields[tag] = [value]
    return fields


def _text(fields: dict[int, list[bytes]], tag: int, *, required: bool = False) -> str | None:
    values = fields.get(tag)
    if not values:
        if required:
            raise ValueError("TrustTunnel deep link is missing required fields")
        return None
    try:
        return values[-1].decode("utf-8")
    except UnicodeDecodeError as exc:
        raise ValueError("Invalid TrustTunnel deep link text field") from exc


def _number(fields: dict[int, list[bytes]], tag: int, default: int) -> int:
    value = fields.get(tag)
    if not value:
        return default
    decoded, offset = _read_varint(value[-1], 0)
    if offset != len(value[-1]):
        raise ValueError("Invalid TrustTunnel deep link version")
    return decoded


def trusttunnel_outbound(deeplink: str) -> dict:
    """Convert only losslessly supported TrustTunnel settings to Hiddify sing-box JSON."""
    fields = _decode_fields(deeplink)
    version = _number(fields, 0, 0)
    if version > 2:
        raise UnsupportedTrustTunnelProfile("TrustTunnel link version is newer than supported")

    # These features affect the actual TLS/client handshake and must not be silently dropped.
    # A TrustTunnel subscription URL carries its own refresh semantics, while custom DNS and
    # IPv6 policy also change how the client reaches the endpoint. Hiddify's outbound cannot
    # represent those fields without changing behavior, so keep the ordinary imports available.
    if any(fields.get(tag) for tag in (7, 8, 10, 11, 13, 14, 15)):
        raise UnsupportedTrustTunnelProfile("TrustTunnel link uses settings not safely mappable to Hiddify")

    has_ipv6 = fields.get(4)
    if has_ipv6:
        if len(has_ipv6[-1]) != 1 or has_ipv6[-1][0] not in (0, 1):
            raise ValueError("Invalid TrustTunnel IPv6 setting")
        if has_ipv6[-1][0] == 0:
            raise UnsupportedTrustTunnelProfile("TrustTunnel IPv6 policy cannot be represented by Hiddify")

    hostname = _text(fields, 1, required=True)
    address = _text(fields, 2, required=True)
    username = _text(fields, 5, required=True)
    password = _text(fields, 6, required=True)
    if not hostname or not address or not username or not password:
        raise ValueError("TrustTunnel deep link is missing required fields")

    parsed_address = urlsplit(f"//{address}")
    if not parsed_address.hostname or parsed_address.port is None:
        raise ValueError("TrustTunnel address must include a host and port")
    if len(fields.get(2, [])) > 1:
        raise UnsupportedTrustTunnelProfile("Multiple TrustTunnel addresses need a dedicated failover profile")

    protocol = fields.get(9, [b"\x01"])[-1]
    if len(protocol) != 1 or protocol[0] not in (1, 2):
        raise UnsupportedTrustTunnelProfile("Unknown TrustTunnel transport")

    tls_profile = fields.get(16)
    outbound = {
        "type": "trusttunnel",
        "tag": "TrustTunnel",
        "server": parsed_address.hostname,
        "server_port": parsed_address.port,
        "username": username,
        "password": password,
        "tls": {
            "enabled": True,
            "server_name": _text(fields, 3) or hostname,
        },
        "quic": protocol[0] == 2,
        "health_check": True,
    }
    if tls_profile:
        if len(tls_profile[-1]) != 1 or tls_profile[-1][0] > 6:
            raise UnsupportedTrustTunnelProfile("Unknown TrustTunnel TLS profile")
        fingerprint = {0: "chrome", 2: "safari", 3: "firefox", 6: None}.get(tls_profile[-1][0], "unsupported")
        if fingerprint == "unsupported":
            raise UnsupportedTrustTunnelProfile("TrustTunnel TLS profile is not supported by Hiddify")
        if protocol[0] == 2 and fingerprint is not None:
            raise UnsupportedTrustTunnelProfile("Custom TLS fingerprints cannot be preserved for TrustTunnel HTTP/3")
        outbound["tls"]["utls"] = {"enabled": fingerprint is not None}
        if fingerprint:
            outbound["tls"]["utls"]["fingerprint"] = fingerprint
    return outbound


async def build_unified_hiddify_profile(subscription_operator, user, deeplink: str) -> str:
    """Build one no-cache Hiddify profile and reject any lossy route conversion."""
    from app.models.settings import ConfigFormat

    outbound = trusttunnel_outbound(deeplink)
    config_text, _ = await subscription_operator.fetch_config(user, ConfigFormat.sing_box)
    links, _ = await subscription_operator.fetch_config(user, ConfigFormat.links)
    config = json.loads(config_text)
    ensure_hiddify_protocols_preserved(links, config)

    outbounds = config.get("outbounds")
    if not isinstance(outbounds, list):
        raise TypeError("Invalid sing-box profile")
    outbounds.append(outbound)
    for item in outbounds:
        if (
            isinstance(item, dict)
            and item.get("type") == "selector"
            and isinstance(item.get("outbounds"), list)
            and outbound["tag"] not in item["outbounds"]
        ):
            item["outbounds"].append(outbound["tag"])
    return json.dumps(config, separators=(",", ":"))
