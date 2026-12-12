# Configure the NemesIIS lab endpoint. Run as Administrator after the base
# install (IIS, Sysmon binaries, Wazuh agent) has finished.
#   powershell -ExecutionPolicy Bypass -File setup-endpoint.ps1 -LabDir C:\nemesiis-lab
param([string]$LabDir = 'C:\nemesiis-lab')
$ErrorActionPreference = 'Stop'

# 1. Sysmon with the lab configuration (process creation + web script file creation).
$sysmon = Join-Path $LabDir 'sysmon\Sysmon64.exe'
if (Get-Service Sysmon64 -ErrorAction SilentlyContinue) {
    & $sysmon -c (Join-Path $LabDir 'sysmon-nemesiis.xml')
} else {
    & $sysmon -accepteula -i (Join-Path $LabDir 'sysmon-nemesiis.xml')
}

# 2. Wazuh agent log sources: Sysmon, Defender, live IIS logs and the replay file.
#    Rerunning replaces the block added by an earlier run.
$conf = 'C:\Program Files (x86)\ossec-agent\ossec.conf'
New-Item -ItemType Directory -Force (Join-Path $LabDir 'replay') | Out-Null
$replay = Join-Path $LabDir 'replay\iis-replay.log'
if (-not (Test-Path $replay)) { New-Item -ItemType File $replay | Out-Null }  # the agent keeps it open on reruns
$text = Get-Content -Raw $conf
$text = $text -replace '(?s)\r?\n<!-- nemesiis-lab log sources -->.*?</ossec_config>\r?\n?', ''
[IO.File]::WriteAllText($conf, $text, (New-Object Text.UTF8Encoding $false))  # no BOM
Add-Content -Path $conf -Encoding UTF8 -Value @"

<!-- nemesiis-lab log sources -->
<ossec_config>
  <localfile>
    <location>Microsoft-Windows-Sysmon/Operational</location>
    <log_format>eventchannel</log_format>
  </localfile>
  <localfile>
    <location>Microsoft-Windows-Windows Defender/Operational</location>
    <log_format>eventchannel</log_format>
  </localfile>
  <localfile>
    <location>C:\inetpub\logs\LogFiles\W3SVC1\u_ex*.log</location>
    <log_format>iis</log_format>
  </localfile>
  <localfile>
    <location>$LabDir\replay\iis-replay.log</location>
    <log_format>iis</log_format>
  </localfile>
</ossec_config>
"@

# IIS creates the day's log file on its first request. Create it now, so the
# restarted agent tails it from the start instead of finding it mid-run and
# reading from its end (Logcollector's default for files it discovers).
Invoke-WebRequest -UseBasicParsing http://localhost/ | Out-Null
netsh http flush logbuffer | Out-Null

# Start (or restart) the agent. The MSI installs the service without starting
# it, so on a fresh endpoint there is no ossec.log yet. Restart-Service returns
# before the agent is reading logs: wait until it has connected, or events
# written in the next minute are missed.
$agentLog = 'C:\Program Files (x86)\ossec-agent\ossec.log'
$seen = @(Get-Content $agentLog -ErrorAction SilentlyContinue).Count
Restart-Service WazuhSvc
for ($i = 0; $i -lt 60; $i++) {
    $new = Get-Content $agentLog -ErrorAction SilentlyContinue | Select-Object -Skip $seen
    if ($new | Select-String 'Connected to the server') { break }
    Start-Sleep -Seconds 3
}
$new | Select-String 'Connected to the server|u_ex' | ForEach-Object { $_.Line }

# 3. Emulation page, reachable only from localhost, and a writable aspnet_client
#    folder so the inert marker file can be dropped by the app pool identity.
$web = 'C:\inetpub\wwwroot'
New-Item -ItemType Directory -Force "$web\lab", "$web\aspnet_client" | Out-Null
Copy-Item (Join-Path $LabDir 'emulate.aspx') "$web\lab\emulate.aspx" -Force
icacls "$web\aspnet_client" /grant 'IIS_IUSRS:(OI)(CI)M' | Out-Null

Get-Service Sysmon64, WazuhSvc, W3SVC | Format-Table Name, Status -AutoSize
