"""Contract tests for the disposable lab's HTTPS probes. No external traffic."""

import json
import shutil
import subprocess
import sys
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import Mock

import pytest
import yaml

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))
import run_detection_flow as flow  # noqa: E402


@pytest.mark.parametrize("host, port", [("wazuh.dashboard", 5601), ("wazuh.indexer", 9200)])
def test_https_uses_local_dns_and_private_input(monkeypatch, tmp_path, host, port):
    run = Mock(return_value=SimpleNamespace(returncode=0, stdout=json.dumps({"ok": True})))
    monkeypatch.setattr(flow.subprocess, "run", run)
    synthetic = "Flow." + "a" * 36 + "9Q"
    assert flow.https(tmp_path, synthetic, host, port, "/status") == {"ok": True}
    args = run.call_args.args[0]
    assert args[:2] == ["curl", "-q"]
    assert args[args.index("--resolve") + 1] == f"{host}:{port}:127.0.0.1"
    assert args[args.index("--cacert") + 1] == str(tmp_path / "certs/root-ca.pem")
    assert args[args.index("--noproxy") + 1] == "*"
    assert args[args.index("--config") + 1] == "-"
    assert args[-1] == f"https://{host}:{port}/status"
    assert all(synthetic not in arg for arg in args)
    assert synthetic in run.call_args.kwargs["input"]


@pytest.mark.parametrize("host, port, value", [
    ("unrelated.invalid", 9200, "synthetic"),
    ("wazuh.indexer", 5601, "synthetic"),
    ("wazuh.indexer", 9200, "two\nlines"),
    ("wazuh.indexer", 9200, ""),
])
def test_unexpected_settings_fail_before_curl(monkeypatch, tmp_path, host, port, value):
    run = Mock()
    monkeypatch.setattr(flow.subprocess, "run", run)
    with pytest.raises(ValueError):
        flow.https(tmp_path, value, host, port, "/")
    run.assert_not_called()


def test_probe_failure_omits_response_and_diagnostics(monkeypatch, tmp_path):
    run = Mock(return_value=SimpleNamespace(returncode=22, stdout="sample body", stderr="sample error"))
    monkeypatch.setattr(flow.subprocess, "run", run)
    with pytest.raises(RuntimeError) as error:
        flow.https(tmp_path, "synthetic", "wazuh.indexer", 9200, "/status?sample")
    assert "sample" not in str(error.value)
    assert "synthetic" not in str(error.value)


def test_dashboard_checks_the_indexer_hostname():
    folder = ROOT / "infrastructure/docker/full-stack"
    config = yaml.safe_load((folder / "opensearch_dashboards.yml").read_text())
    assert config["opensearch.hosts"] == "https://wazuh.indexer:9200"
    assert config["opensearch.ssl.verificationMode"] == "full"
    assert config["opensearch.ssl.certificateAuthorities"]
    services = yaml.safe_load((folder / "docker-compose.yml").read_text())["services"]
    for service in services.values():
        for port in service.get("ports", []):
            assert port.startswith("127.0.0.1:")


@pytest.mark.skipif(shutil.which("bash") is None, reason="Bash launcher requires Bash")
@pytest.mark.parametrize("kind", ["shared", "linked", "linked-settings", "linked-certs", "linked-users"])
def test_launcher_rejects_unsafe_directories_before_docker(tmp_path, kind):
    work = tmp_path / "work"
    private = tmp_path / "private"
    private.mkdir(mode=0o700)
    if kind == "linked":
        work.symlink_to(private, target_is_directory=True)
    else:
        work.mkdir(mode=0o700)
        if kind == "shared":
            work.chmod(0o755)
        elif kind == "linked-settings":
            (work / "flow.env").symlink_to(tmp_path / "absent")
        elif kind == "linked-users":
            (work / "internal_users.yml").symlink_to(tmp_path / "absent")
        else:
            (work / "certs").symlink_to(private, target_is_directory=True)

    # Expose only the directory utilities. This test must never start Docker.
    tools = tmp_path / "bin"
    tools.mkdir()
    for name in ("dirname", "mkdir", "stat"):
        (tools / name).symlink_to(shutil.which(name))
    result = subprocess.run(
        [shutil.which("bash"), str(ROOT / "scripts/start_wazuh_full_stack.sh"), str(work)],
        env={"PATH": str(tools)}, capture_output=True, text=True, timeout=5,
    )
    assert result.returncode == 1
    assert "Use a dedicated directory" in result.stderr
