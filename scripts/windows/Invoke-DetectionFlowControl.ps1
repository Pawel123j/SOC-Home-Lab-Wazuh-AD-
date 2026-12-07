<#
.SYNOPSIS
    Control and neutral PowerShell events for the agent -> manager -> Dashboard check.

.DESCRIPTION
    Run on ws01 (lab VM with Sysmon and the Wazuh agent) as the lab administrator.
    Both commands are read-only: they print the date, the state of three
    services and the members of the local Administrators group. Nothing is
    downloaded, installed or changed.

    1. Control: the inventory script passed as -EncodedCommand (base64 of 200+
       characters). Sysmon EID 1 -> agent -> manager must raise rule 100212.
    2. Neutral: powershell.exe -NoProfile -Command Get-Date. Must raise no
       100xxx alert.

    The script text must stay equal to CONTROL_SCRIPT in
    scripts/run_detection_flow.py (tests/test_detection_flow.py checks it), so
    the lab run and the CI run send the same command line.

    It prints the UTC start time and both command lines. Find the results with
    the query in docs/04-detection-results.md ("Przebieg agent -> manager ->
    dashboard").
#>
$ErrorActionPreference = 'Stop'

$ControlScript = 'Get-Date; Get-Service -Name WinRM, Sysmon64, WazuhSvc | Select-Object Name, Status; Get-LocalGroupMember -Group Administrators'
$Encoded = [Convert]::ToBase64String([Text.Encoding]::Unicode.GetBytes($ControlScript))
if ($Encoded.Length -lt 200) { throw "Encoded command is $($Encoded.Length) chars; rule 100212 needs 200+." }

$PowerShell = "$env:SystemRoot\System32\WindowsPowerShell\v1.0\powershell.exe"
$Start = (Get-Date).ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ')
Write-Output "start_utc: $Start"
Write-Output "control:  powershell.exe -NoProfile -EncodedCommand $Encoded"
& $PowerShell -NoProfile -EncodedCommand $Encoded | Out-Null
Start-Sleep -Seconds 5
Write-Output "neutral:  powershell.exe -NoProfile -Command Get-Date"
& $PowerShell -NoProfile -Command Get-Date | Out-Null
