# Generate NemesIIS-shaped telemetry on the lab endpoint.
#   powershell -ExecutionPolicy Bypass -File run-emulation.ps1 -LabDir C:\nemesiis-lab
# Part A sends benign requests that a scanner and an operator would leave in
# the IIS log (probe, output read-back, normal traffic). Part B appends the
# exploit-shaped request lines from tests/fixtures/iis-replay.log to the
# replay file, so the request-layer rules see the published path shapes
# without sending exploit traffic to a live server. Part C then walks the
# emulator through each post-exploitation step, in the order an intrusion
# unfolds, so correlation rule 114295 can join the two.
param([string]$LabDir = 'C:\nemesiis-lab')
$ErrorActionPreference = 'Stop'
$base = 'http://localhost'

function Get-Url([string]$path) {
    try { (Invoke-WebRequest -UseBasicParsing "$base$path").StatusCode }
    catch { [int]$_.Exception.Response.StatusCode }
}

Write-Host '== A. request layer (live IIS log)'
foreach ($p in '/', '/iisstart.htm', '/nemesiis-probe.aspx', '/o_lab001.txt') {
    Write-Host ("{0,-28} {1}" -f $p, (Get-Url $p))
}

Write-Host '== B. exploit-shaped request replay'
$now = (Get-Date).ToUniversalTime().ToString('yyyy-MM-dd HH:mm:ss')
$lines = Get-Content -Encoding UTF8 (Join-Path $LabDir 'iis-replay.log') | ForEach-Object { $_ -replace '^\S+ \S+', $now }
[IO.File]::AppendAllLines((Join-Path $LabDir 'replay\iis-replay.log'), [string[]]$lines, (New-Object Text.UTF8Encoding $false))
Write-Host "$($lines.Count) lines appended"

Write-Host '== C. host layer (emulator)'
Get-Url '/lab/emulate.aspx?step=cleanup' | Out-Null   # remove files from earlier runs
foreach ($step in 'whoami', 'marker', 'machinekey', 'cradle', 'dropmarker') {
    Write-Host ("{0,-12} {1}" -f $step, (Get-Url "/lab/emulate.aspx?step=$step"))
    Start-Sleep -Seconds 2
}

netsh http flush logbuffer | Out-Null
Write-Host 'done; alerts reach the manager within a few seconds'
