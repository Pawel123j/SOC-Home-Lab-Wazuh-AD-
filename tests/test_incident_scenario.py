"""Static checks of the INC-LAB-001 scenario and of the replay's verdict logic.

No Docker here: the real-manager replay is scripts/run_incident_scenario.py
(CI job "Scenariusz incydentu"). These tests keep the scenario honest:
every correlation rule has a step that must trigger it and a control step
that must not, and every address and host stays inside the lab.
"""

import ipaddress
import json
import re
import sys
from pathlib import Path
from xml.etree import ElementTree

ROOT = Path(__file__).parents[1]
sys.path.insert(0, str(ROOT / "scripts"))
import run_incident_scenario as scenario_runner  # noqa: E402

SCENARIO = json.loads(scenario_runner.DEFAULT_SCENARIO.read_text(encoding="utf-8"))
RULES = {rule.get("id"): rule for rule in
         ElementTree.parse(ROOT / "detection-rules/custom-wazuh-rules.xml").getroot().iter("rule")}
LAB = [ipaddress.ip_network("192.168.0.0/16"), ipaddress.ip_network("127.0.0.0/8")]


def correlation_rules():
    return {rule_id for rule_id, rule in RULES.items()
            if rule.get("frequency") or rule.find("if_matched_sid") is not None
            or rule.find("if_matched_group") is not None}


def expected_ids(control):
    return {rule_id for step in SCENARIO["steps"] if step.get("control", False) == control
            for rule_id in step["expect"]}


def test_every_expected_rule_exists():
    assert sorted((expected_ids(True) | expected_ids(False)) - RULES.keys()) == []


def test_every_correlation_rule_must_fire_in_an_attack_step():
    # 100230 alone is shown by control K8: on WS01 it is replaced by its child 100231.
    fired = expected_ids(False) | {"100230"}
    assert sorted(correlation_rules() - fired) == []


def test_every_correlation_rule_has_a_control_that_must_not_fire_it():
    guarded = set()
    for step in SCENARIO["steps"]:
        if step.get("control"):
            assert step["guards"], step["id"]
            assert not set(step["guards"]) & set(step["expect"]), step["id"]
            guarded |= set(step["guards"])
    assert sorted(correlation_rules() - guarded) == []


def test_only_lab_addresses_and_hosts():
    text = json.dumps(SCENARIO, ensure_ascii=False)
    for address in re.findall(r"\b\d{1,3}(?:\.\d{1,3}){3}\b", text):
        assert any(ipaddress.ip_address(address) in net for net in LAB), address
    for url_host in re.findall(r"https?://([^/:'\"\\ ]+)", text):
        assert any(ipaddress.ip_address(url_host) in net for net in LAB), url_host
    for agent in SCENARIO["agents"].values():
        assert ipaddress.ip_address(agent["ip"]) in LAB[0]


def test_events_are_built_in_order_with_agent_headers():
    events = scenario_runner.build_events(SCENARIO, 123456)
    total = sum(step.get("repeat", 1) * len(step.get("steps", [step])) for step in SCENARIO["steps"])
    assert len(events) == total
    assert len({tag for _, tag, _ in events}) == total
    assert [step_id for step_id, *_ in events] == sorted(
        (step_id for step_id, *_ in events), key=[s["id"] for s in SCENARIO["steps"]].index)
    for step_id, tag, message in events:
        step = next(s for s in SCENARIO["steps"] if s["id"] == step_id)
        if "syslog" in step:
            assert message == f"1:/var/log/auth.log:{tag}"
            assert " wazuh-srv sshd[" in tag
        else:
            agent = SCENARIO["agents"][step["agent"]]
            header = f"f:[{agent['id']}] ({step['agent']}) {agent['ip']}->EventChannel:"
            assert message.startswith(header)
            event = json.loads(message[len(header):])
            assert f"<EventRecordID>{tag}</EventRecordID>" in event["Event"]
            assert f"<Computer>{step['agent']}.soclab.local</Computer>" in event["Event"]


def _verdict(alert_rules):
    events = scenario_runner.build_events(SCENARIO, 1)
    alerts = {tag: {"rule": {"id": rule, "level": 3, "description": ""}, "agent": {"name": "x"}}
              for (step_id, tag, _), rule in zip(events, alert_rules(events)) if rule}
    steps, _ = scenario_runner.evaluate(SCENARIO, events, {}, alerts)
    return {s["id"]: s["passed"] for s in steps}


def _as_expected(events):
    """Assign each step's expected custom alerts to its last events."""
    rules = [None] * len(events)
    for step in SCENARIO["steps"]:
        indexes = [i for i, (step_id, *_) in enumerate(events) if step_id == step["id"]]
        wanted = [rule for rule, count in step["expect"].items() for _ in range(count)]
        for i, rule in zip(reversed(indexes), wanted):
            rules[i] = rule
    return rules


def test_expected_alerts_pass_and_builtin_alerts_are_ignored():
    def rules(events):
        out = _as_expected(events)
        return [r or "5710" for r in out]   # built-in alerts on every other event
    assert all(_verdict(rules).values())


def test_correlation_alert_in_a_control_step_fails_it():
    def rules(events):
        out = _as_expected(events)
        out[[step_id for step_id, *_ in events].index("K7")] = "100297"
        return out
    verdict = _verdict(rules)
    assert verdict["K7"] is False
    assert sum(not passed for passed in verdict.values()) == 1


def test_missing_correlation_alert_fails_the_step():
    def rules(events):
        return [None if r == "100231" else r for r in _as_expected(events)]
    assert _verdict(rules)["A9"] is False


def test_rule_descriptions_use_only_decoded_fields():
    # Wazuh 4.7 expands $(field) only for decoder fields; $(agent.name) printed "on :".
    for rule_id, rule in RULES.items():
        assert "$(agent." not in rule.findtext("description", ""), rule_id
