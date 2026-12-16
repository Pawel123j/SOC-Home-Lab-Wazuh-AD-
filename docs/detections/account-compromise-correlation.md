# Korelacja: włamanie na hosta Windows poprzedzające rozpoznanie

## Technika ataku

Wzorzec przejętego hosta: najpierw udany atak na hasło zdalnej usługi
(RDP/SMB), potem rozpoznanie środowiska Active Directory wykonane z wnętrza
tej samej maszyny. Rozpoznanie tuż po włamaniu to inny sygnał niż `whoami`
wykonane przez administratora w środku dnia pracy.

## Źródło logu

Pochodna — reguła nadbudowuje alerty `100120` (brute force RDP/SMB) i `100250`
(polecenia rozpoznania). Nie analizuje żadnego surowego zdarzenia; działa
wyłącznie na wyjściu innych reguł.

## Logika detekcji

`100297` strzela na każdym alercie `100250` (polecenie rozpoznania), który
pojawi się w oknie 1800 s po alercie `100120` **na tym samym hoście**. Klucz
korelacji to `<same_location />`: lokalizacja zdarzenia z agenta to
`(ws01) 192.168.20.20->EventChannel`, wspólna dla kanału Security (4625, brute
force) i Sysmona (EID 1, rozpoznanie).

Wcześniej reguła używała `same_field agent.name`. Na managerze Wazuh 4.7.5
nigdy wtedy nie strzelała: `agent.name` nie jest polem dekodera, więc
porównanie zawsze wypadało negatywnie. Wykazał to scenariusz [INC-LAB-001](../05-incident-scenario.md).

## Reguła Wazuh

```xml
<rule id="100297" level="13" frequency="2" timeframe="1800">
  <if_sid>100250</if_sid>
  <if_matched_sid>100120</if_matched_sid>
  <same_location />
  <description>Likely account compromise: Windows brute force followed by AD recon on the same host</description>
  <mitre>
    <id>T1110.001</id>
    <id>T1087.002</id>
  </mitre>
  <group>attack,correlation,</group>
</rule>
```

## Mapowanie MITRE ATT&CK

- `T1087.002`
- `T1110.001`

## Oczekiwany alert

- `100297`, level 13 — eskalacja; host jest w polu `agent.name` alertu (opis
  nie używa `$(agent.name)`, bo Wazuh 4.7 nie rozwija go w opisie).

## Co zmieniono i dlaczego

Poprzednia wersja łączyła `100110` (brute force **SSH**, Linux) z `100250`
(rozpoznanie, **Windows**) **bez żadnego klucza korelacji**. Miało to dwie wady
naraz:

1. **Brak klucza** — oba zdarzenia mogły pochodzić z różnych hostów i adresów.
   Brute force SSH na serwer Wazuha i niezwiązane `whoami /groups` na stacji
   roboczej w tych samych 30 minutach wyzwalały alert level 13.
2. **Niespójność źródeł** — SSH (Linux) i Sysmon (Windows) nie mają wspólnego
   pola, więc nie istniał identyfikator, po którym dałoby się je powiązać.
   Dodanie `same_source_ip` nic by nie dało: zdarzenie Sysmona nie niesie
   `srcip` napastnika z sesji SSH.

Naprawa trzyma łańcuch w obrębie jednego systemu — brute force RDP/SMB na
hoście Windows, a następnie rozpoznanie na **tym samym** hoście — i wiąże je
lokalizacją agenta (`same_location`). To ta sama konwencja korelacji, co
w regułach `100299` (C2 na jednym agencie) i `100231`.

## Fałszywe alarmy

Wymóg **tego samego hosta** po serii nieudanych logowań znacząco zawęża
trafienia względem poprzedniej wersji. Fałszywy alarm
jest wciąż możliwy, gdy administrator prowadzi rozpoznanie na hoście, który
niezależnie był celem brute-force — ale musi to być ten sam host, nie dowolny
w sieci.

## Ograniczenia

- **Nie obejmuje ścieżki SSH.** Włamanie na Linuksa zakończone sukcesem jest
  pokryte osobno regułą `100111` (brute force SSH → udane logowanie z tego
  samego IP). Ta reguła celowo dotyczy tylko hostów Windows.
- **`frequency=2`** nie oznacza dwóch poleceń rozpoznania. Wazuh wymaga
  `frequency >= 2` dla `if_matched_sid`; zmierzone na managerze 4.7.5 wartość 2
  oznacza jedno wcześniejsze `100120`, więc **każde** polecenie rozpoznania po
  brute force na tym samym hoście daje osobny alert `100297` (w scenariuszu
  dwa polecenia = dwa alerty).

## Status weryfikacji

**Sprawdzona na prawdziwym managerze Wazuh 4.7.5 na zdarzeniach syntetycznych**
(scenariusz [INC-LAB-001](../05-incident-scenario.md), job CI „Scenariusz incydentu"): po 10 zdarzeniach 4625
z Kali na WS01 oba polecenia rozpoznania dają `100297`, a te same polecenia na
DC01 (krok kontrolny K7) dają tylko `100250`. Nie sprawdzono zbierania przez
agenta Windows ani prawdziwego AD.

## Walidacja

Co jest sprawdzane automatycznie przy każdym pushu
(`.github/workflows/validate.yml`):

- poprawność składni reguł i unikalność identyfikatorów,
- spójność łańcuchów `if_sid` / `if_matched_sid`,
- poprawność tagów MITRE,
- zgodność poziomów alertów w tej dokumentacji z definicjami reguł.

Job „Scenariusz incydentu" odtwarza [INC-LAB-001](../05-incident-scenario.md) na prawdziwym managerze
Wazuh 4.7.5 i wymaga dokładnie oczekiwanych alertów w każdym kroku.

Czego **nie** sprawdza CI: zbierania zdarzeń przez agenta Windows z prawdziwego
hosta w domenie — procedura w [04-detection-results.md](../04-detection-results.md),
sekcja „Jak zmierzyć to u siebie".

---

[← Spis scenariuszy](README.md)
