import importlib.util
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import Mock

AGENT_PATH = Path(__file__).parents[1] / "tools" / "trusttunnel_agent" / "agent.py"
SPEC = importlib.util.spec_from_file_location("trusttunnel_access_agent", AGENT_PATH)
assert SPEC and SPEC.loader
agent = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(agent)


def test_export_deeplink_requests_static_hiddify_compatible_link(monkeypatch):
    monkeypatch.setattr(agent, "_required_env", lambda name: {
        "TRUSTTUNNEL_ENDPOINT_BINARY": "/opt/trusttunnel/trusttunnel_endpoint",
        "TRUSTTUNNEL_SETTINGS_FILE": "/opt/trusttunnel/vpn.toml",
        "TRUSTTUNNEL_HOSTS_FILE": "/opt/trusttunnel/hosts.toml",
        "TRUSTTUNNEL_SUBSCRIPTION_ADDRESS": "v1115183.hosted-by-vdsina.com:443",
    }[name])
    run = Mock(return_value=SimpleNamespace(returncode=0, stdout="tt://static-link\n"))
    monkeypatch.setattr(agent.subprocess, "run", run)

    assert agent._export_deeplink("planb_0123456789abcdef01234567") == "tt://static-link"
    command = run.call_args.args[0]
    assert command[1:3] == ["/opt/trusttunnel/vpn.toml", "/opt/trusttunnel/hosts.toml"]
    assert command[-3:] == ["v1115183.hosted-by-vdsina.com:443", "--format", "deeplink"]
    assert "--subscription-only" not in command


def test_agent_token_reads_systemd_credential(monkeypatch, tmp_path):
    credential = tmp_path / "TRUSTTUNNEL_AGENT_TOKEN"
    credential.write_text("a" * 64)
    monkeypatch.delenv("TRUSTTUNNEL_AGENT_TOKEN", raising=False)
    monkeypatch.setenv("CREDENTIALS_DIRECTORY", str(tmp_path))

    assert agent._agent_token() == "a" * 64
