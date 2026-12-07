"""The control/neutral pair of the agent -> manager -> Dashboard run.

Runs rule 100212's own PCRE2 patterns on the events that
scripts/run_detection_flow.py sends (decoded as Wazuh 4.7 stores them), and
checks that the Windows lab script sends the same command. The real-stack run
is the CI job "Przebieg manager -> Indexer -> Dashboard".
"""

import base64
import json
import re
import sys
from pathlib import Path

ROOT = Path(__file__).parents[1]
sys.path.insert(0, str(ROOT / "scripts"))
sys.path.insert(0, str(ROOT / "tests"))
import run_detection_flow as flow  # noqa: E402
from run_wazuh_fixtures import to_eventchannel  # noqa: E402
from test_field_patterns import decoded, matches  # noqa: E402

PS1 = ROOT / "scripts/windows/Invoke-DetectionFlowControl.ps1"


def event(command_line):
    return decoded(flow.sysmon_process_event(command_line, "2026-12-07T21:05:34.000Z"))


def test_control_event_matches_rule_100212():
    assert len(flow.encoded(flow.CONTROL_SCRIPT)) >= 200
    assert matches("100212", event(flow.control_command_line()))


def test_neutral_event_does_not_match_rule_100212():
    assert not matches("100212", event(flow.neutral_command_line()))


def test_previous_documented_benign_command_was_too_short_for_100212():
    # HUMAN_ACTION_REQUIRED.md used to suggest -EncodedCommand of 'Get-Date':
    # 24 base64 characters, so 100212 could never fire on it in the lab.
    short = f"powershell.exe -NoProfile -EncodedCommand {flow.encoded('Get-Date')}"
    assert len(flow.encoded("Get-Date")) == 24
    assert not matches("100212", event(short))


def test_windows_script_sends_the_same_control_command():
    text = PS1.read_text(encoding="utf-8")
    script = re.search(r"^\$ControlScript = '(.*)'$", text, re.M).group(1)
    assert script == flow.CONTROL_SCRIPT
    # PowerShell's [Text.Encoding]::Unicode is UTF-16LE, as flow.encoded() uses.
    assert base64.b64decode(flow.encoded(script)).decode("utf-16-le") == script


def test_events_render_as_windows_agent_lines():
    for command_line in (flow.control_command_line(), flow.neutral_command_line()):
        line = json.loads(to_eventchannel(flow.sysmon_process_event(command_line, "2026-12-07T21:05:34.000Z")))
        assert "<EventID>1</EventID>" in line["Event"]
        assert "<Channel>Microsoft-Windows-Sysmon/Operational</Channel>" in line["Event"]


def test_query_selects_by_event_record_id():
    body = flow.query(["1", "2"])
    assert body["query"] == {"terms": {"data.win.system.eventRecordID": ["1", "2"]}}
