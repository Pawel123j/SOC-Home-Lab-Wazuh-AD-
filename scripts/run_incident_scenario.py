"""Replay a fictitious incident on an isolated Wazuh manager and check every alert.

    scripts/start_wazuh_test_manager.sh wazuh-fixtures
    python3 scripts/run_incident_scenario.py --container wazuh-fixtures --output /tmp/inc-lab-001.json

The scenario (infrastructure/docker/scenarios/inc-lab-001.json) is a timeline
of synthetic events from the lab: SSH brute force on wazuh-srv, SMB brute force
and AD reconnaissance on WS01, a PowerShell stager, LSASS access, a Run key and
an archive followed by a burst of connections. Control steps (``"control":
true``) stay below a threshold or use a different correlation key, and must not
produce the correlation alert.

How events reach the manager:

* Windows events go to the analysisd queue as a Windows agent sends them
  (``f:[id] (name) ip->EventChannel:{...}``), so the real ``windows_eventchannel``
  decoder runs and ``agent.name`` is the lab host (ws01, dc01, ws02);
* sshd lines go as the manager's own ``/var/log/auth.log`` (wazuh-srv is the
  SSH target in the lab), so the built-in sshd decoder and rules run.

Events are sent one at a time; the next one goes only after the previous one
has its line in archives.json. Correlation rules count earlier matches, so the
order must be the order of the scenario, not the order of analysisd threads.

The run passes only if, for every step, the custom alerts (ID 100000-100999)
produced by that step's own events are exactly the step's ``expect`` map.
Built-in alerts are recorded in the evidence but not asserted.

Correlation state lives in the manager's memory for up to 30 minutes, so run it
on a freshly started manager. Nothing here runs an attack, opens a network
connection or touches a host outside the container.
"""

import argparse
import copy
import json
import sys
import time
from collections import Counter
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from run_wazuh_fixtures import (  # noqa: E402
    ALERTS, ARCHIVES, INJECT, MANAGER_PYTHON, _entries_after, _exec, _line_count, queue_message,
    to_eventchannel,
)

ROOT = Path(__file__).resolve().parents[1]
DEFAULT_SCENARIO = ROOT / "infrastructure/docker/scenarios/inc-lab-001.json"
FIXTURES = ROOT / "infrastructure/docker/test-events"
SYSLOG_HOST = "wazuh-srv"
CUSTOM = range(100000, 101000)


def _windows_event(scenario, step, part, tag):
    if "template" in part:
        event = copy.deepcopy(scenario["templates"][part["template"]])
    else:
        event = json.loads((FIXTURES / part["base"]).read_text(encoding="utf-8"))
    event["win"]["eventdata"].update(part.get("eventdata", {}))
    event["win"]["system"].update(part.get("system", {}))
    event["win"]["system"]["computer"] = f"{step['agent']}.soclab.local"
    event["win"]["system"]["systemTime"] = step["at"].replace("Z", ".0000000Z")
    event["win"]["system"]["eventRecordID"] = tag
    return event


def build_events(scenario, run_id):
    """Return [(step id, tag, queue message)] in scenario order.

    The tag is unique per event and run: eventRecordID for Windows events, the
    sshd PID for syslog lines. It finds the event's archive line and alert.
    """
    events = []
    for number, step in enumerate(scenario["steps"]):
        parts = step.get("steps", [step])
        for n in range(step.get("repeat", 1)):
            for k, part in enumerate(parts):
                index = len(events)
                if "syslog" in step:
                    pid = f"{run_id % 90000 + 10000}{index:04d}"
                    text = step["syslog"].format(pid=pid, n=n, port=40000 + index)
                    stamp = time.strftime("%b %d %H:%M:%S", time.strptime(step["at"], "%Y-%m-%dT%H:%M:%SZ"))
                    line = f"{stamp} {SYSLOG_HOST} {text}"
                    events.append((step["id"], line, f"1:/var/log/auth.log:{line}"))
                else:
                    agent = scenario["agents"][step["agent"]]
                    tag = f"{run_id}{index:04d}"
                    body = to_eventchannel(_windows_event(scenario, step, part, tag))
                    message = queue_message(body, (agent["id"], step["agent"], agent["ip"]))
                    events.append((step["id"], tag, message))
    return events


def entry_tag(entry):
    record = entry.get("data", {}).get("win", {}).get("system", {}).get("eventRecordID")
    return record if record is not None else entry.get("full_log")


def replay(container, events, timeout=60.0, grace=5.0):
    """Send events in order; return ({tag: decoder}, {tag: alert})."""
    if "<logall_json>yes</logall_json>" not in _exec(container, "cat", "/var/ossec/etc/ossec.conf"):
        raise RuntimeError("archives.json is off; start the manager with scripts/start_wazuh_test_manager.sh")
    start = {name: _line_count(container, name) for name in (ARCHIVES, ALERTS)}
    decoders, seen = {}, start[ARCHIVES]
    for _, tag, message in events:
        _exec(container, MANAGER_PYTHON, "-c", INJECT, stdin=message + "\n")
        deadline = time.monotonic() + timeout
        while tag not in decoders:
            new = _entries_after(container, ARCHIVES, seen)
            seen += len(new)
            for entry in new:
                decoders[entry_tag(entry)] = entry.get("decoder", {}).get("name")
            if tag in decoders:
                break
            if time.monotonic() > deadline:
                raise RuntimeError(f"manager did not process event {tag} within {timeout:g}s")
            time.sleep(0.1)
    time.sleep(grace)
    wanted = {tag for _, tag, _ in events}
    alerts = {entry_tag(a): a for a in _entries_after(container, ALERTS, start[ALERTS]) if entry_tag(a) in wanted}
    return decoders, alerts


def evaluate(scenario, events, decoders, alerts):
    steps = []
    for step in scenario["steps"]:
        tags = [tag for step_id, tag, _ in events if step_id == step["id"]]
        rules = [alerts[tag]["rule"]["id"] for tag in tags if tag in alerts]
        custom = Counter(r for r in rules if int(r) in CUSTOM)
        builtin = Counter(r for r in rules if int(r) not in CUSTOM)
        expected = Counter(step["expect"])
        steps.append({
            "id": step["id"], "title": step["title"], "control": step.get("control", False),
            "agent": step.get("agent", SYSLOG_HOST), "events": len(tags),
            "decoders": sorted({str(decoders.get(tag)) for tag in tags}),
            "expected": dict(sorted(expected.items())), "custom_alerts": dict(sorted(custom.items())),
            "builtin_alerts": dict(sorted(builtin.items())), "passed": custom == expected,
        })
    timeline = []
    for step_id, tag, _ in events:
        alert = alerts.get(tag)
        if alert and int(alert["rule"]["id"]) in CUSTOM:
            step = next(s for s in scenario["steps"] if s["id"] == step_id)
            timeline.append({
                "step": step_id, "scenario_time": step["at"], "agent": alert["agent"]["name"],
                "rule": alert["rule"]["id"], "level": alert["rule"]["level"],
                "mitre": alert["rule"].get("mitre", {}).get("id", []),
                "description": alert["rule"]["description"],
            })
    return steps, timeline


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--container", required=True, help="Your isolated Wazuh test container")
    parser.add_argument("--output", required=True, type=Path, help="New evidence JSON file")
    parser.add_argument("--scenario", type=Path, default=DEFAULT_SCENARIO)
    parser.add_argument("--timeout", type=float, default=60.0, help="Seconds to wait for each event")
    args = parser.parse_args()
    scenario = json.loads(args.scenario.read_text(encoding="utf-8"))
    events = build_events(scenario, time.time_ns() // 1000 % 10**9)
    decoders, alerts = replay(args.container, events, args.timeout)
    steps, timeline = evaluate(scenario, events, decoders, alerts)
    report = {
        "scenario": scenario["id"],
        "run_at_utc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "manager": _exec(args.container, "/var/ossec/bin/wazuh-control", "info", "-v").strip(),
        "scope": ("Real Wazuh manager, synthetic events through the sshd and windows_eventchannel "
                  "decoders and the built-in rule chain; no agent, Sysmon, AD or attack was run"),
        "passed": all(s["passed"] for s in steps),
        "steps": steps,
        "timeline": timeline,
    }
    with args.output.open("x", encoding="utf-8") as target:
        json.dump(report, target, indent=2, ensure_ascii=False)
    for s in steps:
        mark = "OK  " if s["passed"] else "FAIL"
        print(f"{mark} {s['id']:<3} {s['agent']:<9} expected={s['expected']} got={s['custom_alerts']}")
    print(f"{sum(s['passed'] for s in steps)}/{len(steps)} steps; {len(timeline)} custom alerts in timeline")
    return 0 if report["passed"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
