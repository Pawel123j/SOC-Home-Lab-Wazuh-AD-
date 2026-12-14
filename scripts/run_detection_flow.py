"""Follow one control event and one neutral event from manager to Dashboard.

Run against the stack from scripts/start_wazuh_full_stack.sh:

    python3 scripts/run_detection_flow.py --flow-dir .detection-flow --output flow.json

Both events are synthetic Sysmon EID 1 (process creation) records from the
same lab administrator on the same workstation, sent to the manager in the
format a Windows agent uses (``f:EventChannel:...`` on the analysisd queue):

* control: the administrator runs a harmless inventory script as
  ``powershell.exe -EncodedCommand`` (base64 of 200+ characters), so rule
  100212 must fire;
* neutral: the same administrator runs ``powershell.exe -NoProfile -Command
  Get-Date``, which must produce no alert at all.

The run passes only if, for the control event, the alert is in alerts.json,
the same alert is a document in the Indexer (``wazuh-alerts-*``) and the
Dashboard server returns that document through its own API; and if the neutral
event was decoded by ``windows_eventchannel`` (archives.json) yet produced no
alert anywhere. The evidence file keeps no password, token or host data beyond
the synthetic lab names.

What it does NOT prove: collection by a real Windows agent and Sysmon. The
same two commands for a real Windows host are in
scripts/windows/Invoke-DetectionFlowControl.ps1.
"""

import argparse
import base64
import json
import re
import subprocess
import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from run_wazuh_fixtures import send_eventchannel  # noqa: E402

CONTAINER = "soc-detection-flow-wazuh.manager-1"
CONTROL_RULE = "100212"
# Read-only inventory an administrator might run. The same text is in
# scripts/windows/Invoke-DetectionFlowControl.ps1 (a test keeps them equal).
CONTROL_SCRIPT = ("Get-Date; Get-Service -Name WinRM, Sysmon64, WazuhSvc | "
                  "Select-Object Name, Status; Get-LocalGroupMember -Group Administrators")
NEUTRAL_COMMAND = "Get-Date"
POWERSHELL = r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe"


def encoded(script):
    """Base64 of UTF-16LE, as powershell.exe -EncodedCommand expects."""
    return base64.b64encode(script.encode("utf-16-le")).decode("ascii")


def control_command_line():
    return f"powershell.exe -NoProfile -EncodedCommand {encoded(CONTROL_SCRIPT)}"


def neutral_command_line():
    return f"powershell.exe -NoProfile -Command {NEUTRAL_COMMAND}"


def sysmon_process_event(command_line, record_time):
    return {"win": {
        "system": {
            "channel": "Microsoft-Windows-Sysmon/Operational",
            "computer": "ws01.soclab.local", "eventID": "1", "eventRecordID": "0",
            "providerName": "Microsoft-Windows-Sysmon", "level": "4",
            "keywords": "0x8000000000000000", "systemTime": record_time,
        },
        "eventdata": {
            "image": POWERSHELL, "commandLine": command_line,
            "parentImage": r"C:\Windows\explorer.exe", "parentCommandLine": r"C:\Windows\Explorer.EXE",
            "user": r"SOCLAB\lab-admin", "processId": "5120", "integrityLevel": "High",
            "utcTime": record_time.replace("T", " ").rstrip("Z")[:23],
        },
    }}


def load_env(flow_dir):
    values = {}
    for line in (flow_dir / "flow.env").read_text().splitlines():
        key, _, value = line.partition("=")
        values[key] = value
    return values


def https(flow_dir, password, host, port, path, body=None, headers=()):
    """curl with the stack's CA; the certificates name the compose hosts."""
    if (host, port) not in {("wazuh.indexer", 9200), ("wazuh.dashboard", 5601)}:
        raise ValueError("Unexpected lab service")
    # Only the generated alphabet is valid in the single-line curl config.
    if not re.fullmatch(r"[a-zA-Z0-9._-]+", password):
        raise ValueError("Invalid lab credential format")
    command = ["curl", "-q", "--config", "-", "-sS", "--fail", "--noproxy", "*",
               "--cacert", str(flow_dir / "certs/root-ca.pem"), "--globoff",
               "--resolve", f"{host}:{port}:127.0.0.1", "-H", "Content-Type: application/json"]
    for header in headers:
        command += ["-H", header]
    if body is not None:
        command += ["-X", "POST", "--data-binary", json.dumps(body)]
    result = subprocess.run(command + [f"https://{host}:{port}{path}"],
                            input=f'user = "admin:{password}"\n',
                            capture_output=True, text=True, timeout=60)
    if result.returncode:
        raise RuntimeError(f"HTTPS request to {host} failed (curl exit {result.returncode})")
    return json.loads(result.stdout)


def query(tags):
    return {"size": 10, "query": {"terms": {"data.win.system.eventRecordID": tags}},
            "_source": ["id", "timestamp", "rule.id", "rule.level", "rule.description",
                        "rule.mitre.id", "agent.id", "agent.name", "decoder.name",
                        "data.win.system.eventRecordID", "data.win.system.computer",
                        "data.win.eventdata.user"]}


def hits(response):
    return [{"index": hit["_index"], "doc_id": hit["_id"], **hit["_source"]}
            for hit in response["hits"]["hits"]]


def wait_for_hits(fetch, tags, want, timeout):
    """Poll until the documents for `want` tags appear; return all hits for `tags`."""
    deadline = time.monotonic() + timeout
    while True:
        found = hits(fetch(query(tags)))
        if want <= {h["data"]["win"]["system"]["eventRecordID"] for h in found}:
            return found
        if time.monotonic() > deadline:
            return found
        time.sleep(2)


def image_of(service):
    result = subprocess.run(["docker", "inspect", "--format", "{{.Config.Image}}",
                             f"soc-detection-flow-{service}-1"], capture_output=True, text=True, timeout=30)
    return result.stdout.strip() or None


def manager_version():
    result = subprocess.run(["docker", "exec", CONTAINER, "/var/ossec/bin/wazuh-control", "info", "-v"],
                            capture_output=True, text=True, timeout=30)
    return result.stdout.strip() or None


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--flow-dir", type=Path, default=Path(".detection-flow"))
    parser.add_argument("--output", required=True, type=Path, help="New evidence JSON file")
    parser.add_argument("--timeout", type=float, default=120.0)
    args = parser.parse_args()
    flow_dir = args.flow_dir.resolve()
    password = load_env(flow_dir)["INDEXER_PASSWORD"]
    now = time.strftime("%Y-%m-%dT%H:%M:%S.000Z", time.gmtime())
    events = [sysmon_process_event(control_command_line(), now),
              sysmon_process_event(neutral_command_line(), now)]

    started = time.monotonic()
    (control_tag, control_alert, control_decoder), (neutral_tag, neutral_alert, neutral_decoder) = \
        send_eventchannel(CONTAINER, events, expect_alert=[0], timeout=args.timeout, grace=3.0)
    tags = [control_tag, neutral_tag]

    def indexer(body):
        return https(flow_dir, password, "wazuh.indexer", 9200, "/wazuh-alerts-*/_search", body)

    def dashboard(body):
        return https(flow_dir, password, "wazuh.dashboard", 5601,
                     "/api/console/proxy?path=wazuh-alerts-*%2F_search&method=POST",
                     body, headers=["osd-xsrf: true"])

    indexed = wait_for_hits(indexer, tags, {control_tag}, args.timeout)
    seen_by_dashboard = wait_for_hits(dashboard, tags, {control_tag}, 30)
    elapsed = round(time.monotonic() - started, 1)

    def by_tag(found, tag):
        return [h for h in found if h["data"]["win"]["system"]["eventRecordID"] == tag]

    control_docs, neutral_docs = by_tag(indexed, control_tag), by_tag(indexed, neutral_tag)
    dashboard_docs = by_tag(seen_by_dashboard, control_tag)
    checks = {
        "control: decoded by windows_eventchannel": control_decoder == "windows_eventchannel",
        f"control: alert {CONTROL_RULE} in alerts.json":
            bool(control_alert) and control_alert["rule"]["id"] == CONTROL_RULE,
        "control: exactly one alert document in Indexer": len(control_docs) == 1,
        "control: Indexer document is the same alert":
            len(control_docs) == 1 and bool(control_alert) and control_docs[0]["id"] == control_alert["id"],
        "control: Dashboard API returns the same document":
            [d["doc_id"] for d in dashboard_docs] == [d["doc_id"] for d in control_docs],
        "neutral: decoded by windows_eventchannel": neutral_decoder == "windows_eventchannel",
        "neutral: no alert in alerts.json": neutral_alert is None,
        "neutral: no alert document in Indexer or Dashboard":
            not neutral_docs and not by_tag(seen_by_dashboard, neutral_tag),
    }
    dashboard_status = https(flow_dir, password, "wazuh.dashboard", 5601, "/api/status")
    report = {
        "scope": ("Real Wazuh 4.7.5 manager, Indexer and Dashboard in local containers; synthetic "
                  "Sysmon events sent in Windows agent format to the analysisd queue. No Windows "
                  "agent, Sysmon or AD: that attempt is pending lab access."),
        "run_at_utc": now,
        "versions": {"manager": manager_version(),
                     # The Indexer answers "7.10.2" for client compatibility; the image tag is exact.
                     "indexer_image": image_of("wazuh.indexer"),
                     "dashboard_image": image_of("wazuh.dashboard"),
                     "dashboard_opensearch": dashboard_status["version"]["number"]},
        "seconds_from_send_to_dashboard": elapsed,
        "control": {"command_line": control_command_line(), "script": CONTROL_SCRIPT,
                    "event_record_id": control_tag, "decoder": control_decoder,
                    "alert": control_docs[0] if control_docs else None,
                    "dashboard_doc_ids": [d["doc_id"] for d in dashboard_docs]},
        "neutral": {"command_line": neutral_command_line(), "event_record_id": neutral_tag,
                    "decoder": neutral_decoder,
                    "alert": neutral_alert["rule"]["id"] if neutral_alert else None,
                    "indexer_docs": len(neutral_docs)},
        "checks": checks,
        "passed": all(checks.values()),
        "windows_agent": "pending: needs the VirtualBox lab (scripts/windows/Invoke-DetectionFlowControl.ps1)",
    }
    with args.output.open("x", encoding="utf-8") as target:
        json.dump(report, target, indent=2, ensure_ascii=False)
    for name, ok in checks.items():
        print(f"{'PASS' if ok else 'FAIL'}  {name}")
    if control_docs:
        alert = control_docs[0]
        print(f"control alert {alert['rule']['id']} level {alert['rule']['level']} "
              f"id {alert['id']} -> {alert['index']}/{alert['doc_id']} ({elapsed}s)")
    return 0 if report["passed"] else 1


if __name__ == "__main__":
    sys.exit(main())
