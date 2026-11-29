import base64
import json

import pytest

from app.billing.hiddify import (
    UnsupportedTrustTunnelProfile,
    build_unified_hiddify_profile,
    ensure_hiddify_protocols_preserved,
    trusttunnel_outbound,
)


def _varint(value: int) -> bytes:
    if value < 64:
        return bytes([value])
    if value < 16_384:
        return (value | 0x4000).to_bytes(2, "big")
    raise ValueError("test value too large")


def _deeplink(fields: list[tuple[int, bytes]]) -> str:
    payload = b"".join(_varint(tag) + _varint(len(value)) + value for tag, value in fields)
    return "tt://?" + base64.urlsafe_b64encode(payload).decode().rstrip("=")


def test_trusttunnel_deeplink_maps_to_hiddify_outbound():
    link = _deeplink(
        [
            (0, _varint(2)),
            (1, b"vpn.example.com"),
            (2, b"203.0.113.20:443"),
            (3, b"front.example.com"),
            (5, b"user-1"),
            (6, b"secret-value"),
            (9, b"\x01"),
            (12, b"Plan B"),
            (16, b"\x00"),
        ]
    )

    outbound = trusttunnel_outbound(link)

    assert outbound == {
        "type": "trusttunnel",
        "tag": "TrustTunnel",
        "server": "203.0.113.20",
        "server_port": 443,
        "username": "user-1",
        "password": "secret-value",
        "tls": {
            "enabled": True,
            "server_name": "front.example.com",
            "utls": {"enabled": True, "fingerprint": "chrome"},
        },
        "quic": False,
        "health_check": True,
    }


@pytest.mark.parametrize("tag,value", [(7, b"\x01"), (8, b"certificate"), (10, b"\x01"), (11, b"aa/bb"), (15, b"abc")])
def test_unsupported_tls_features_fail_closed(tag: int, value: bytes):
    link = _deeplink(
        [
            (1, b"vpn.example.com"),
            (2, b"203.0.113.20:443"),
            (5, b"user-1"),
            (6, b"secret-value"),
            (tag, value),
        ]
    )

    with pytest.raises(UnsupportedTrustTunnelProfile):
        trusttunnel_outbound(link)


@pytest.mark.parametrize("tag,value", [(4, b"\x00"), (13, b"\x071.1.1.1"), (14, b"https://sub.example.com/token")])
def test_unsupported_network_policy_features_fail_closed(tag: int, value: bytes):
    link = _deeplink(
        [
            (1, b"vpn.example.com"),
            (2, b"203.0.113.20:443"),
            (5, b"user-1"),
            (6, b"secret-value"),
            (tag, value),
        ]
    )

    with pytest.raises(UnsupportedTrustTunnelProfile):
        trusttunnel_outbound(link)


def test_unknown_fields_are_ignored_and_http2_is_default():
    link = _deeplink(
        [
            (1, b"vpn.example.com"),
            (2, b"vpn.example.com:8443"),
            (5, b"user-1"),
            (6, b"secret-value"),
            (99, b"future-field"),
        ]
    )

    outbound = trusttunnel_outbound(link)

    assert outbound["server"] == "vpn.example.com"
    assert outbound["server_port"] == 8443
    assert outbound["tls"]["server_name"] == "vpn.example.com"
    assert outbound["quic"] is False


def test_boringssl_profile_does_not_fall_back_to_chrome_fingerprint():
    link = _deeplink(
        [
            (1, b"vpn.example.com"),
            (2, b"203.0.113.20:443"),
            (5, b"user-1"),
            (6, b"secret-value"),
            (16, b"\x06"),
        ]
    )

    outbound = trusttunnel_outbound(link)

    assert outbound["tls"]["utls"] == {"enabled": False}


@pytest.mark.parametrize("profile", [1, 4, 5])
def test_unrepresentable_tls_profiles_fail_closed(profile: int):
    link = _deeplink(
        [
            (1, b"vpn.example.com"),
            (2, b"203.0.113.20:443"),
            (5, b"user-1"),
            (6, b"secret-value"),
            (16, bytes([profile])),
        ]
    )

    with pytest.raises(UnsupportedTrustTunnelProfile):
        trusttunnel_outbound(link)


def test_custom_tls_profile_with_http3_fails_closed():
    link = _deeplink(
        [
            (1, b"vpn.example.com"),
            (2, b"203.0.113.20:443"),
            (5, b"user-1"),
            (6, b"secret-value"),
            (9, b"\x02"),
            (16, b"\x00"),
        ]
    )

    with pytest.raises(UnsupportedTrustTunnelProfile):
        trusttunnel_outbound(link)


def test_http3_without_custom_tls_profile_is_preserved():
    link = _deeplink(
        [
            (1, b"vpn.example.com"),
            (2, b"203.0.113.20:443"),
            (5, b"user-1"),
            (6, b"secret-value"),
            (9, b"\x02"),
        ]
    )

    assert trusttunnel_outbound(link)["quic"] is True


def test_profile_guard_preserves_hysteria2_vless_and_other_supported_routes():
    ensure_hiddify_protocols_preserved(
        "hysteria2://token@example.com:443\nvless://uuid@example.com:443\n",
        {"outbounds": [{"type": "hysteria2"}, {"type": "vless"}]},
    )


def test_profile_guard_rejects_a_profile_that_would_drop_an_active_route():
    with pytest.raises(UnsupportedTrustTunnelProfile):
        ensure_hiddify_protocols_preserved(
            "hysteria2://token@example.com:443\nvless://uuid@example.com:443\n",
            {"outbounds": [{"type": "hysteria2"}]},
        )


def test_profile_guard_rejects_dropped_nodes_even_when_protocol_type_remains():
    with pytest.raises(UnsupportedTrustTunnelProfile):
        ensure_hiddify_protocols_preserved(
            "vless://first@example.com:443\nvless://second@example.com:443\n",
            {"outbounds": [{"type": "vless"}]},
        )


def test_profile_guard_rejects_protocols_without_a_faithful_singbox_mapping():
    with pytest.raises(UnsupportedTrustTunnelProfile):
        ensure_hiddify_protocols_preserved(
            "reality://not-a-supported-share-link\n",
            {"outbounds": [{"type": "vless"}]},
        )


@pytest.mark.asyncio
async def test_unified_profile_adds_trusttunnel_without_dropping_existing_routes():
    class FakeSubscriptionOperator:
        async def fetch_config(self, user, client_type):
            if client_type.value == "sing_box":
                return json.dumps(
                    {
                        "outbounds": [
                            {"type": "selector", "tag": "proxy", "outbounds": ["H2", "VLESS"]},
                            {"type": "hysteria2", "tag": "H2"},
                            {"type": "vless", "tag": "VLESS"},
                        ]
                    }
                ), "application/json"
            return "hysteria2://token@example.com:443\nvless://uuid@example.com:443\n", "text/plain"

    link = _deeplink(
        [
            (1, b"vpn.example.com"),
            (2, b"203.0.113.20:443"),
            (5, b"user-1"),
            (6, b"secret-value"),
        ]
    )

    rendered = await build_unified_hiddify_profile(FakeSubscriptionOperator(), object(), link)
    config = json.loads(rendered)

    assert [item["type"] for item in config["outbounds"]] == ["selector", "hysteria2", "vless", "trusttunnel"]
    assert config["outbounds"][0]["outbounds"] == ["H2", "VLESS", "TrustTunnel"]
