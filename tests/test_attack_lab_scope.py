"""The attack simulations refuse targets outside the lab address plan.

Only the guards are exercised here; no attack script is run. Addresses come
from docs/01-architecture.md: wazuh-srv 192.168.10.0/24, DC01/WS01
192.168.20.0/24, Kali 192.168.30.0/24.
"""

import argparse
import importlib.util
import re
import sys
import types
from pathlib import Path

import pytest

ROOT = Path(__file__).parents[1]
SPEC = importlib.util.spec_from_file_location("exfil", ROOT / "attacks/05-data-exfiltration.py")
EXFIL = importlib.util.module_from_spec(SPEC)
# The script needs requests only to send; a stub keeps this test offline.
sys.modules.setdefault("requests", types.ModuleType("requests"))
SPEC.loader.exec_module(EXFIL)


@pytest.mark.parametrize("url", ["http://192.168.30.30:8000/upload", "http://192.168.30.7/u"])
def test_exfil_accepts_kali_receiver(url):
    assert EXFIL.lab_target(url) == url


@pytest.mark.parametrize("url", [
    "http://8.8.8.8/upload", "https://192.168.30.30/upload", "http://example.com/upload",
    "http://192.168.20.20/upload", "http://192.168.30.30.example.com/u", "ftp://192.168.30.30/u",
])
def test_exfil_refuses_anything_else(url):
    with pytest.raises(argparse.ArgumentTypeError):
        EXFIL.lab_target(url)


def _bash_guard():
    text = (ROOT / "attacks/01-brute-force-ssh.sh").read_text(encoding="utf-8")
    pattern = re.search(r'\[\[ "\$TARGET" =~ (\S+) \]\]', text).group(1)
    # The guard runs before the tool checks and before hydra.
    assert text.index(pattern) < text.index("command -v") < text.index('timeout "$DURATION" hydra')
    return re.compile(pattern.replace("\\\\", "\\"))


@pytest.mark.parametrize("target,allowed", [
    ("192.168.10.10", True), ("192.168.20.20", True), ("192.168.30.30", False),
    ("10.0.0.1", False), ("192.168.10.10.evil", False), ("example.com", False),
])
def test_ssh_brute_force_target_must_be_lab_host(target, allowed):
    assert bool(_bash_guard().fullmatch(target)) is allowed


def test_mshta_remote_host_is_validated():
    text = (ROOT / "attacks/04-suspicious-process.ps1").read_text(encoding="utf-8")
    pattern = re.search(r"\[ValidatePattern\('([^']+)'\)\]\s*\[string\] \$AttackerHost", text).group(1)
    assert re.fullmatch(pattern, "192.168.30.30")
    assert not re.fullmatch(pattern, "8.8.8.8")
    assert not re.fullmatch(pattern, "192.168.30.255")
