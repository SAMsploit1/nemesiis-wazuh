# Prepare any Windows machine as a NemesIIS lab endpoint: IIS with ASP.NET 4.8,
# Sysmon, and a Wazuh agent enrolled with your manager. Works the same on a
# local VM (Hyper-V, VMware, VirtualBox, Proxmox) or a cloud instance.
# Run as Administrator from the repository checkout:
#   powershell -ExecutionPolicy Bypass -File lab\windows\install-prereqs.ps1 -Manager 192.0.2.10
# -Manager       address of your Wazuh manager (agents connect to 1514/tcp and enrol on 1515/tcp)
# -WazuhVersion  agent version; use your manager's version (the agent must not be newer)
# Steps that are already done (IIS installed, Sysmon present, agent installed) are skipped.
param(
    [Parameter(Mandatory)][string]$Manager,
    [string]$AgentName = $env:COMPUTERNAME,
    [string]$WazuhVersion = '4.14.11',
    [string]$LabDir = 'C:\nemesiis-lab'
)
$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'
[Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12
New-Item -ItemType Directory -Force $LabDir | Out-Null

# 1. IIS with ASP.NET 4.8 and W3C logging. Server and client Windows name these differently.
if ((Get-CimInstance Win32_OperatingSystem).ProductType -eq 1) {
    Enable-WindowsOptionalFeature -Online -All -NoRestart -FeatureName `
        IIS-WebServerRole, IIS-WebServer, IIS-ASPNET45, IIS-HttpLogging | Out-Null
} else {
    Install-WindowsFeature Web-Server, Web-Asp-Net45, Web-Http-Logging | Out-Null
}
Write-Host 'IIS with ASP.NET 4.8: installed'

# 2. Sysmon binaries. An existing Sysmon installation is kept; setup-endpoint.ps1
#    applies the lab configuration to whichever Sysmon is present.
if (Get-Service Sysmon64, Sysmon -ErrorAction SilentlyContinue) {
    Write-Host 'Sysmon: already installed'
} elseif (-not (Test-Path "$LabDir\sysmon\Sysmon64.exe")) {
    Invoke-WebRequest https://download.sysinternals.com/files/Sysmon.zip -OutFile "$LabDir\Sysmon.zip"
    Expand-Archive "$LabDir\Sysmon.zip" -DestinationPath "$LabDir\sysmon" -Force
    Write-Host "Sysmon: downloaded to $LabDir\sysmon"
}

# 3. Wazuh agent, enrolled with your manager. An existing agent is kept as it is.
if (Get-Service WazuhSvc -ErrorAction SilentlyContinue) {
    Write-Host 'Wazuh agent: already installed'
} else {
    $msi = "$LabDir\wazuh-agent-$WazuhVersion-1.msi"
    Invoke-WebRequest "https://packages.wazuh.com/4.x/windows/wazuh-agent-$WazuhVersion-1.msi" -OutFile $msi
    Start-Process msiexec.exe -Wait -ArgumentList "/i `"$msi`" /q WAZUH_MANAGER=$Manager WAZUH_AGENT_NAME=$AgentName"
    Write-Host "Wazuh agent $WazuhVersion`: installed for manager $Manager as $AgentName"
}
