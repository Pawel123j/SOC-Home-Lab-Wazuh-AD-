# Eksfiltracja danych przez HTTP

## Technika ataku

Spakowanie zebranych danych do archiwum w katalogu tymczasowym, a następnie
wysłanie go na serwer napastnika serią żądań HTTP.

## Źródło logu

Sysmon EID 11 (`FileCreate`) dla `100232` i EID 3 (`NetworkConnect`) dla `100233`/`100230`.

## Logika detekcji

Znów kompozycja słabych sygnałów.

`100232` (level 6) odnotowuje utworzenie archiwum w katalogu tymczasowym. Samo
w sobie zdarza się stale i nie zasługuje na uwagę analityka — dlatego level 6,
czyli poniżej progu reagowania.

`100233` (level 3) to cegiełka: jedno połączenie poza zakresy stacji i managera.
Negatywny lookahead w wyrażeniu wyklucza adresację wewnętrzną (`192.168.20.`,
`192.168.10.`, `10.`, `127.`, `169.254.`), więc normalna komunikacja wewnątrz
laboratorium nie generuje alertów. Połączenia PowerShella trafiają do `100213`
(zdefiniowanej wcześniej) i liczą się do `100299`, nie tutaj.

`100230` (level 10) wykrywa 20+ trafień `100233` tego samego procesu do tego
samego adresu w 300 s. Wcześniej liczyła bezpośrednio wbudowaną `61605`
(Sysmon EID 3, level 0). Wazuh nie zapamiętuje zdarzeń, które kończą się regułą
o poziomie 0, więc licznik nie rósł i reguła nigdy nie strzelała. Wykazał to
scenariusz [INC-LAB-001](../05-incident-scenario.md).

`100231` (level 12) składa oba w jeden sygnał: *spakowano dane, a zaraz potem
wysłano je na zewnątrz*. Dopasowuje grupę `exfil_indicator` na tym samym agencie
(`same_location`; wcześniejsze `same_field agent.name` nigdy nie było spełnione),
więc kolejne wskaźniki eksfiltracji wystarczy oznaczyć tą grupą. Gdy archiwum
już było, 20. połączenie daje od razu `100231` zamiast `100230`.

## Reguła Wazuh

```xml
<rule id="100232" level="6">
  <if_sid>61613</if_sid>
  <field name="win.eventdata.targetFilename" type="pcre2">(?i)\\\\(Temp|Windows\\\\Temp|Public|AppData\\\\Local\\\\Temp)\\\\[^\\]+\.(zip|rar|7z|tar\.gz|tgz)$</field>
  <description>Archive file created in temp folder: $(win.eventdata.targetFilename) by $(win.eventdata.image)</description>
  <mitre>
    <id>T1560.001</id>
  </mitre>
  <group>collection,sysmon,exfil_indicator,</group>
</rule>

<rule id="100233" level="3">
  <if_sid>61605</if_sid>
  <field name="win.eventdata.destinationIp" type="pcre2">^(?!192\.168\.20\.|127\.|10\.|169\.254\.|192\.168\.10\.)</field>
  <description>Outbound connection by $(win.eventdata.image) to $(win.eventdata.destinationIp):$(win.eventdata.destinationPort) outside WS/manager ranges</description>
  <mitre>
    <id>T1041</id>
  </mitre>
  <group>sysmon,network_outbound,</group>
</rule>

<rule id="100230" level="10" frequency="20" timeframe="300">
  <if_matched_sid>100233</if_matched_sid>
  <same_field>win.eventdata.image</same_field>
  <same_field>win.eventdata.destinationIp</same_field>
  <description>Possible data exfiltration: $(win.eventdata.image) made 20+ connections to $(win.eventdata.destinationIp) in 5 min</description>
  <mitre>
    <id>T1041</id>
    <id>T1030</id>
  </mitre>
  <group>exfiltration,sysmon,attack,exfil_indicator,</group>
</rule>

<rule id="100231" level="12" frequency="2" timeframe="600">
  <if_matched_group>exfil_indicator</if_matched_group>
  <same_location />
  <description>Suspicious archive creation followed by 20+ external connections on the same host: possible data exfiltration</description>
  <mitre>
    <id>T1041</id>
    <id>T1560.001</id>
  </mitre>
  <group>attack,exfiltration,correlation,</group>
</rule>
```

## Mapowanie MITRE ATT&CK

- `T1030`
- `T1041`
- `T1560.001`

## Oczekiwany alert

- `100233`, level 3 — każde połączenie poza zakresy wewnętrzne, tylko kontekst.
- `100232`, level 6 — poniżej progu triage, widoczne tylko w wyszukiwaniu.
- `100230`, level 10 — triage.
- `100231`, level 12 — alert operacyjny, od którego zaczyna się zgłoszenie.

## Fałszywe alarmy

- **Kopie zapasowe i synchronizacja chmurowa** tworzą archiwa i wysyłają je
  na zewnątrz — czyli dokładnie wzorzec `100231`. To najpoważniejsze źródło
  fałszywych alarmów i w środowisku z OneDrive/Dropbox reguła wymaga wykluczeń
  po `image`.
- **Aktualizacje oprogramowania** potrafią wygenerować serię połączeń
  przekraczającą próg `100230`.

## Ograniczenia

Archiwum utworzone przez **PowerShell** (`Compress-Archive`) trafia w Wazuh
4.7 do wbudowanej reguły `92212` (level 14, „Suspicious file compression
activity by powershell"), sprawdzanej przed `100232`. Alert jest więc wyższy,
ale nie ma grupy `exfil_indicator`, więc nie liczy się do korelacji `100231`.
Fikstura testowa używa dlatego `7z.exe`, dla którego strzela `100232`.

Reguła łapie naiwny wariant „spakuj i wyślij przez HTTP". **Nie wykryje**:

| Technika | Dlaczego nie |
|---|---|
| Eksfiltracja przez DNS | Dane w zapytaniach DNS; wymaga analizy entropii i długości nazw |
| Wysyłka do usług chmurowych | Ruch idzie do legalnych adresów; wymaga inspekcji TLS albo DLP |
| Transfer powolny | Rozłożenie na dni omija okno 300 s |
| Steganografia | Praktycznie niewykrywalne bez analizy behawioralnej |

Pierwsze dwie pozycje są w roadmapie.

## Walidacja

Co jest sprawdzane automatycznie przy każdym pushu
(`.github/workflows/validate.yml`):

- poprawność składni reguł i unikalność identyfikatorów,
- spójność łańcuchów `if_sid` / `if_matched_sid`,
- poprawność tagów MITRE,
- zgodność poziomów alertów w tej dokumentacji z definicjami reguł.

Na prawdziwym managerze Wazuh 4.7.5 (job „Prawdziwy Wazuh manager" w CI,
`scripts/run_wazuh_fixtures.py --transport eventchannel`) sprawdzane jest, że
`100232` strzela na syntetycznej fiksturze, a nie strzela na próbce neutralnej.

Job „Scenariusz incydentu" odtwarza sekwencję na tym samym managerze: 19
połączeń nie daje `100230` (K6), 20 połączeń z DC01 bez archiwum daje `100230`
(K8), a archiwum plus 20 połączeń na WS01 daje `100231` (A9).

Czego **nie** sprawdza CI: zbierania zdarzenia przez agenta i Sysmona na
prawdziwym Windowsie. Procedura w
[04-detection-results.md](../04-detection-results.md), sekcja „Jak zmierzyć
to u siebie".

---

[← Spis scenariuszy](README.md)
