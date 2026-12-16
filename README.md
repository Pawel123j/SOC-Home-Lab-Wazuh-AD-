# SOC Home Lab — Wazuh SIEM with Active Directory

> A Security Operations Center home laboratory project designed to demonstrate practical detection engineering, incident response, and threat hunting skills for a junior SOC Analyst role.

[![Wazuh](https://img.shields.io/badge/SIEM-Wazuh%204.7-blue)](https://wazuh.com/)
[![MITRE](https://img.shields.io/badge/Framework-MITRE%20ATT%26CK-red)](https://attack.mitre.org/)
[![Lab](https://img.shields.io/badge/Type-Home%20Lab-green)](#)
[![License: All rights reserved](https://img.shields.io/badge/license-All%20rights%20reserved-red.svg)](LICENSE)
[![Walidacja detekcji](https://github.com/Pawel123j/SOC-Home-Lab-Wazuh-AD-/actions/workflows/validate.yml/badge.svg)](https://github.com/Pawel123j/SOC-Home-Lab-Wazuh-AD-/actions/workflows/validate.yml)

---

> ⚠️ **Skrypty w `attacks/` symulują ofensywne techniki MITRE ATT&CK**
> (brute force, zrzut poświadczeń, eksfiltracja) po to, żeby sprawdzić, czy reguły
> detekcyjne działają. Uruchamiaj je wyłącznie na maszynach, które kontrolujesz.
> Goście Vagranta mają interfejs NAT do pobierania pakietów; wspólna sieć
> host-only nie filtruje ruchu między nimi ani nie gwarantuje braku wyjścia
> gości do internetu. Uruchamianie skryptów w sieci, której nie
> jesteś właścicielem lub na którą nie masz pisemnej zgody, jest nielegalne
> w wielu jurysdykcjach. Szczegóły i ograniczenia są w
> [architekturze](docs/01-architecture.md).

## Scenariusz incydentu od startu labu do analizy

[`docs/05-incident-scenario.md`](docs/05-incident-scenario.md) prowadzi przez
fikcyjny incydent **INC-LAB-001**: brute force SSH i SMB z Kali, rozpoznanie AD,
stager PowerShell, dostęp do LSASS, trwałość w `Run` i eksfiltrację. Od czystego
checkoutu, z samym Dockerem i Pythonem 3.11+:

```bash
scripts/start_wazuh_test_manager.sh wazuh-scenario
python3 scripts/run_incident_scenario.py --container wazuh-scenario --output /tmp/inc-lab-001.json
docker rm -f wazuh-scenario
```

Oczekiwany wynik: `17/17 steps` i kod wyjścia `0`. Dziewięć kroków ataku musi dać
dokładnie oczekiwane alerty (w tym korelacje `100111`, `100297`, `100299`,
`100231`), a osiem kroków kontrolnych (poniżej progu, inny adres, inny host)
nie może dać alertu korelacyjnego. Zdarzenia trafiają tylko do lokalnego
kontenera; nic nie jest wysyłane do sieci. Przykładowy raport z analizy:
[`reports/INC-LAB-001-example.md`](reports/INC-LAB-001-example.md).

Ten scenariusz wykazał, że `100297`, `100299`, `100230` i `100231` wcześniej
**nigdy nie strzelały** na Wazuh 4.7.5 mimo zielonej walidacji statycznej;
poprawki są opisane w dokumencie.

## Weryfikacja w CI

Repozytorium zawiera reguły detekcyjne, scenariusze i infrastrukturę jako kod.
Bramka CI sprawdza ich strukturę, spójność lokalnych łańcuchów i treść dokumentacji:

| Sprawdzenie | Zakres |
|---|---|
| Reguły Wazuh | poprawność XML, unikalność ID, format ID (1–6 cyfr ASCII, jak w `wazuh-analysisd`), zakres ID własnych, `level`, `description`, mapowanie MITRE, spójność łańcuchów `if_sid` |
| Reguły Sigma | poprawność YAML i pola wymagane przez specyfikację |
| Zdarzenia testowe | poprawny JSON i struktura, której oczekuje dekoder Wazuha (w tym `Level` + `Keywords`) |
| Prawdziwy Wazuh manager 4.7.5 | każda reguła jednozdarzeniowa strzela na swojej fiksturze i nie strzela na próbce neutralnej, przez dekoder `windows_eventchannel` |
| Scenariusz INC-LAB-001 | sekwencja fikcyjnych zdarzeń na prawdziwym managerze: reguły korelacyjne strzelają w krokach ataku i milczą w krokach kontrolnych |
| Granica labu | skrypty w `attacks/` odrzucają cele spoza adresacji labu (testy w `tests/test_attack_lab_scope.py`) |
| Dokumentacja | poziomy i MITRE w tabelach oraz bloki XML reguł zgodne z `custom-wazuh-rules.xml` |
| Ansible / compose | parsowanie YAML, składnia skryptów powłoki, `docker compose config` |

Lokalnie (Python 3.11+, CI używa 3.12; bez Dockera, VM ani sieci poza PyPI):

```bash
python3 -m venv .venv
. .venv/bin/activate
python3 -m pip install -r requirements-test.txt
python3 scripts/validate_detections.py
python3 -m pytest -q tests
python3 scripts/validate_docs_against_rules.py
```

Każda z trzech komend kończy się kodem `0`; pierwsza wypisuje
`OK — wszystkie sprawdzenia przeszły.` Bez kroku `pip install` walidator
kończy się błędem `ModuleNotFoundError: No module named 'defusedxml'`.

Ten sam test na prawdziwym managerze lokalnie (wymaga Dockera):

```bash
scripts/start_wazuh_test_manager.sh wazuh-fixtures
python3 scripts/run_wazuh_fixtures.py --container wazuh-fixtures --transport eventchannel --output /tmp/wazuh-eventchannel.json
```

**Czego CI nie robi:** nie ma agenta Windows ani Sysmona, więc nie sprawdza
zbierania zdarzeń z prawdziwego hosta; nie ma AD. Reguły korelacyjne są
sprawdzane na syntetycznej sekwencji (INC-LAB-001), a nie na ruchu z labu. Szczegóły:
[`HUMAN_ACTION_REQUIRED.md`](HUMAN_ACTION_REQUIRED.md).

## Detection catalogue

Ten detection scenarios in [`docs/detections/`](docs/detections/) — one file per
scenario, covering all 19 custom Wazuh rules. Each documents the attack technique,
log source, detection logic, the rule itself, MITRE mapping, expected alert,
**false positives and limitations**.

The limitations are written honestly: rule `100297` correlates an SSH brute force
with Windows reconnaissance commands without a shared key, so the two events can
come from different hosts. That is documented as a known weakness with a proposed
fix, not presented as working.

> **On evidence:** no document in this repository reports alert counts or TP/FP
> rates from an attack run. The lab uses four VMs and cannot run in CI. What CI
> does verify on every push: rule syntax, unique IDs, `if_sid` chain integrity,
> MITRE tag validity, that the alert levels and rule snippets quoted in the
> documentation match the rule definitions, that each of the 12 single-event
> rules fires on its synthetic event — and stays silent on a neutral one — in a
> real Wazuh 4.7.5 manager, through the Windows EventChannel decoder, and that the
> correlation rules fire on the synthetic INC-LAB-001 sequence and stay silent on
> its control steps.

## Project Purpose

This repository documents a SOC home lab designed to demonstrate Tier 1 / Tier 2 analyst workflows. Its intended detection lifecycle is:

1. Deploy a realistic enterprise-like environment (domain controller, workstation, attacker host).
2. Onboard endpoints into a centralized log pipeline (Wazuh + Sysmon).
3. Execute representative adversary techniques mapped to **MITRE ATT&CK**.
4. Write and tune **custom detection rules** (Wazuh XML + Sigma).
5. Triage the generated alerts and produce an **incident report** as a real analyst would.

Docelowe środowisko składa się z czterech VM Vagrant: managera Wazuh, kontrolera
domeny, stacji Windows i Kali. Vagrantfile używa wspólnej sieci host-only
`192.168.0.0/16` oraz domyślnego NAT do pobierania pakietów. To demonstracja,
nie izolowana topologia VLAN; potrzeba około 32 GiB RAM, a pełne uruchomienie VM
nie było walidowane w bieżącym środowisku.

---

## Technology Stack

| Layer | Component | Version | Role |
|---|---|---|---|
| Hypervisor | VirtualBox 7.0+ | Configured Vagrant provider; VMware has not been validated |
| Provisioning | Vagrant + Ansible | 2.4 / 2.15 | Reproducible builds |
| SIEM | Wazuh Manager + Indexer + Dashboard | 4.7.x | Central log analysis |
| Server OS | Ubuntu Server | 22.04 LTS | Wazuh host |
| Domain | Windows Server | 2019 | Active Directory DC |
| Endpoint | Windows 10 Pro | 22H2 | Victim workstation |
| Telemetry | Sysmon + SwiftOnSecurity config | 15.x | Deep Windows event logging |
| Attacker | Kali Linux | 2024.x | Offensive tooling |
| Detection | Sigma | latest | Vendor-neutral rules |

---

## Architecture & Log Flow

```mermaid
flowchart LR
    subgraph HOSTONLY["Wspólna sieć host-only 192.168.0.0/16 — bez izolacji między rolami"]
        KALI["Kali<br/>192.168.30.30"]
        DC["DC01 · AD DS / DNS<br/>192.168.20.10"]
        WS["WS01 · Sysmon<br/>192.168.20.20"]
        WAZUH["Wazuh · Manager / Indexer / Dashboard<br/>192.168.10.10"]
    end
    NAT["Domyślny NAT Vagranta<br/>pobieranie pakietów / możliwe wyjście"]
    KALI -->|kontrolowane scenariusze| DC
    KALI -->|kontrolowane scenariusze| WS
    DC -->|logi Windows · TCP/1514| WAZUH
    WS -->|Sysmon · TCP/1514| WAZUH
    WAZUH --> ALERTS["Wazuh Dashboard · triage"]
    NAT -. interfejs każdej VM .-> HOSTONLY
```

### How a log becomes an alert

```mermaid
sequenceDiagram
    participant A as Attacker (Kali)
    participant V as Victim (WS01)
    participant S as Sysmon
    participant W as Wazuh Agent
    participant M as Wazuh Manager
    participant D as Dashboard

    A->>V: Run an authorized simulation
    V->>S: Write a Windows event
    S->>W: Write to Microsoft-Windows-Sysmon/Operational
    W->>M: Forward over TCP 1514
    M->>M: Decoder parses event
    M->>M: Rule engine evaluates the event
    M->>D: Matching alert, if the decoder and rule conditions match
```

---

## Repository Layout

```
soc-home-lab/
├── README.md                            ← you are here
├── docs/
│   ├── 01-architecture.md               implemented topology and limits
│   ├── 02-installation.md               Wazuh manager + agent install guide (PL)
│   ├── 03-attack-scenarios.md           5 scenarios × MITRE ATT&CK
│   ├── 04-detection-results.md          expected alerts, derived from the rules
│   ├── 05-incident-scenario.md          INC-LAB-001: lab start → detection → analysis
│   └── detections/                      10 detection scenarios, one per file
├── infrastructure/
│   ├── vagrant/Vagrantfile              4 VMs orchestrated as code
│   └── ansible/                         playbooks for agent rollout
├── attacks/
│   ├── 01-brute-force-ssh.sh            T1110.001 — password guessing
│   ├── 02-mimikatz-simulation.ps1       T1003.001 — LSASS memory
│   ├── 03-powershell-empire.md          T1059.001 — PowerShell C2
│   ├── 04-suspicious-process.ps1        T1218 — signed binary proxy exec
│   └── 05-data-exfiltration.py          T1041 — exfil over C2
├── detection-rules/
│   ├── custom-wazuh-rules.xml           19 custom rules with comments
│   └── sigma-rules/                     4 portable Sigma rules
└── reports/
    ├── incident-report-template.md      IR write-up template
    └── INC-LAB-001-example.md           filled report for the fictitious scenario
```

---

## Quick Start

```bash
# 1. Bring up all four VMs (first run may take considerably longer)
cd infrastructure/vagrant
vagrant up

# 2. Configure the Windows endpoints with Ansible
cd ../ansible
python3 -m venv .venv
source .venv/bin/activate
python3 -m pip install -r requirements-controller.txt
ansible-galaxy collection install -r requirements.yml
ansible-playbook -i inventory.yml site.yml

# 3. Log in to the Wazuh dashboard
#    https://192.168.10.10
#    user: admin   password: generated in /etc/wazuh-passwords.txt on wazuh-srv

# 4. Run only an authorized scenario from Kali
vagrant ssh kali
bash /root/attacks/01-brute-force-ssh.sh

# 5. Watch the alerts appear in the dashboard
```

---

## What This Lab Demonstrates

- **Detection Engineering** — tuning custom rules against event samples, not just enabling vendor content.
- **MITRE ATT&CK literacy** — every scenario is mapped to a specific technique ID with kill-chain context.
- **Triage & IR fundamentals** — a structured incident report template aligned with NIST SP 800-61.
- **Infrastructure as Code** — Vagrant and Ansible describe a reproducible local lab; setup time depends on the hypervisor and downloads.
- **Tool fluency** — Wazuh, Sigma, Sysmon, Hydra, Ansible, PowerShell, Linux, Active Directory.

---

## Lessons Learned (what I'd change in production)

These are the gaps between a home lab and a real production SOC — items I would treat as P1 follow-ups on day one of a real job:

1. **Log retention is fake here.** The lab keeps everything on one indexer node. In production I'd front Wazuh's indexer with hot/warm/cold ILM in OpenSearch and ship to immutable cold storage (e.g. S3 with object lock) for the regulator-mandated retention period (12–24 months depending on jurisdiction).
2. **No high availability.** A single Wazuh manager is a single point of failure. Production deployment requires a cluster (master + 2 workers minimum) behind a load balancer, and a multi-node indexer cluster with a quorum.
3. **Detection coverage is shallow.** 19 custom rules is a portfolio piece, not a baseline. The next step is mapping coverage against MITRE ATT&CK using DeTT&CT and tracking which sub-techniques have zero detections.
4. **No tuning loop.** In production I'd track every alert by analyst disposition (TP / FP / B-TP) in a ticketing system and feed FP rates back into rule tuning weekly. Rules without an owner get deprecated.
5. **No SOAR / playbooks.** Manual triage scales to ~50 alerts/day per analyst. Anything above that requires automated enrichment (AbuseIPDB, VT, internal CMDB) and one-click containment — I'd integrate Shuffle or TheHive + Cortex.
6. **Threat intelligence is missing.** No MISP feed, no automated IoC matching, no STIX/TAXII ingestion. The CDB lists in Wazuh are an okay starting point but they don't replace a real TIP.
7. **The "attacker" runs from inside the perimeter.** Real adversaries come through email, exposed RDP, supply chain. The lab would benefit from a simulated email gateway (e.g. an attacker mailbox + GoPhish) to test the full intrusion chain.
8. **No DFIR-ready endpoint.** Wazuh File Integrity Monitoring is useful but I'd add Velociraptor for hunt-time forensic collection, and EDR (Defender for Endpoint or CrowdStrike) for kernel-level visibility that Sysmon cannot give.
9. **AD is a single forest with default GPOs.** Production AD needs a tiering model (Tier 0/1/2), LAPS, gMSA for service accounts, and at minimum a hardened baseline (CIS L1).
10. **No purple team cadence.** Detections drift. I'd run quarterly purple-team exercises using Atomic Red Team / Caldera and measure mean-time-to-detect (MTTD) per technique.

---

## Author

Built as a portfolio project for a junior SOC Analyst role. Feedback and PRs are welcome.

**Licence:** All rights reserved. © 2026 Paweł Jankowicz. No use, copying, modification or distribution without written permission. See [LICENSE](LICENSE).

## Weryfikacja środowiska — 2026-10-17

Walidatory przeszły: 18 reguł Wazuh, 4 Sigma, 10 plików zdarzeń i zgodność 16 dokumentów z 18 regułami. `docker compose -f infrastructure/docker/docker-compose.yml config -q` także przeszedł. Uruchomiono wyłącznie walidację statyczną, bez symulacji ataków.

Pełny lab Windows/Active Directory/Wazuh nie został uruchomiony. Nie ma nowych wyników TP/FP, korelacji między hostami ani alertów z prawdziwego managera. Przed użyciem operacyjnym wykonaj opisany harness i zachowaj rzeczywiste zdarzenia oraz alerty jako dowody; sama poprawność składni reguł tego nie zastępuje. Nie wdrożono infrastruktury.
