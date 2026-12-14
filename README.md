# NemesIIS (CVE-2026-142748) detection for Wazuh

[Hands-on lab guide](docs/LAB.md) · [Recorded results](tests/results-wazuh-4.14.11.txt)

## Table of Contents

* [Introduction](#introduction)
* [Prerequisites](#prerequisites)
* [Installation and Configuration](#installation-and-configuration)
* [Integration Steps](#integration-steps)
* [Integration Testing](#integration-testing)
* [Sources](#sources)

### Introduction

NemesIIS (CVE-2026-142748) is a pre-authentication remote code execution flaw in ASP.NET on .NET Framework under IIS. A chain of legacy path handling and cookieless session URLs lets an attacker inject code into ASP.NET page compilation. Microsoft fixed it on December 8, 2026, CISA added it to KEV on December 9, and mass exploitation started the same week.

Patching is the fix. This ruleset helps you find out whether someone got in before you patched, and catch attempts afterwards. It watches three places:

| Layer | Log source | What it catches |
| --- | --- | --- |
| Request | IIS W3C access log | WinSxS `aspnet_webadmin` traversal, .NET code in the URL path, cookieless tokens with typographic quotes or line separators, scanner probes, command-output read-back |
| Process | Sysmon Event 1 | `w3wp.exe` starting shells and recon tools, NemesIIS command markers, download cradles, machineKey searches, VB.NET compilation |
| File | Sysmon Event 11 | Keyed web shell names, scripts written to web folders, `o_xxxxxx.txt` command-output files |

Correlation rules raise the level when an exploit request is followed by an output read-back from the same source, or comes within five minutes of `w3wp.exe` starting a shell, in either arrival order.

The rules use only stock Wazuh decoders. There is no new decoder to install.

### Prerequisites

- Wazuh manager 4.x (tested on 4.14.11).
- Windows IIS servers with the Wazuh agent.
- Sysmon on those servers, logging process creation (Event 1) and file creation (Event 11) for the paths in [lab/windows/sysmon-nemesiis.xml](lab/windows/sysmon-nemesiis.xml). Merge those `FileCreate` includes into your existing Sysmon configuration.
- IIS logging in W3C format with the default field set.

### Installation and Configuration

On the manager, copy [ruleset/rules/nemesiis_rules.xml](ruleset/rules/nemesiis_rules.xml) to `/var/ossec/etc/rules/`. Check that rule IDs 114270–114299 are free in your deployment, validate the configuration, and restart:

```sh
cp ruleset/rules/nemesiis_rules.xml /var/ossec/etc/rules/
chown wazuh:wazuh /var/ossec/etc/rules/nemesiis_rules.xml
/var/ossec/bin/wazuh-analysisd -t
systemctl restart wazuh-manager
```

On each IIS agent, add this block inside `ossec.conf` (adjust `W3SVC1` to your site ID) and restart the agent:

```xml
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
</ossec_config>
```

### Integration Steps

| Rule | Level | Layer | Meaning | ATT&CK |
| --- | --- | --- | --- | --- |
| 114271 | 12 | Request | Path reaches WinSxS `aspnet_webadmin` | T1190 |
| 114272 | 12 | Request | .NET code fragments in the URL path | T1190 |
| 114273 | 10 | Request | Cookieless token with typographic quotes or line separators | T1190, T1027 |
| 114274 | 10 | Request | Scanner probe path | T1595.002 |
| 114276 | 8 | Request | Command-output read-back (`o_xxxxxx.txt`) | T1505.003 |
| 114277 | 14 | Correlation | Exploit request then read-back from the same source within 5 minutes | T1190, T1505.003 |
| 114280 | 12 | Process | `w3wp.exe` spawned a shell or recon tool | T1505.003, T1059 |
| 114281 | 15 | Process | NemesIIS command markers (`NEMESIIS-RCE`, `__NEM_`, `C:\Windows\TEMP\o_xxxxxx.txt`) | T1505.003, T1059.003 |
| 114282 | 7 | Process | `w3wp.exe` compiled VB.NET source with `vbc.exe` | T1505.003 |
| 114284 | 13 | Process | `w3wp.exe` searched for the machineKey | T1552.001 |
| 114285 | 10 | Process | Any machineKey lookup with findstr, appcmd, aspnet_regiis, reg or PowerShell | T1552.001 |
| 114286 | 14 | Process | `w3wp.exe` launched a download cradle | T1105, T1505.003 |
| 114290 | 12 | File | `w3wp.exe`, `cmd.exe` or PowerShell wrote a server-side script to a web folder | T1505.003 |
| 114291 | 14 | File | Published NemesIIS web shell name created | T1505.003 |
| 114292 | 11 | File | `o_xxxxxx.txt` command-output file created in `C:\Windows\Temp` | T1059.003 |
| 114295 | 15 | Correlation | Exploit request, then `w3wp.exe` started a shell, recon tool, machineKey search or cradle within 5 minutes | T1190, T1505.003 |
| 114296 | 15 | Correlation | The same pair arriving in the opposite order: process event first, exploit request second | T1190, T1505.003 |

Search for `rule.groups:nemesiis` in the Wazuh dashboard. When something fires:

1. Patch first if you haven't. Install the December 8, 2026 .NET Framework update and restart IIS.
2. Treat 114281, 114291, 114295, 114296 and 114277 as a confirmed compromise. Isolate the host.
3. Rotate the ASP.NET machineKey on every affected application, including auto-generated keys, if 114284 or any host-layer rule fired. A stolen key still works after patching.
4. Look for persistence: new `.aspx` files, scheduled tasks, services and startup scripts.

**False positives and tuning**

- 114280: some line-of-business apps start `cmd.exe` from `w3wp.exe` on purpose. Exclude them by command line in a child rule at level 0, not by removing `cmd.exe`.
- 114282: VB.NET sites compile with `vbc.exe` after every deployment or app pool recycle. Disable it for those servers.
- 114285: administrators read machineKeys too. It is a hunting signal at level 10.
- 114290: deployments that copy pages with PowerShell or `cmd.exe` trigger it. Web Deploy (`msdeploy.exe`) does not.
- 114276: any file called `o_` plus six letters or digits matches. It stays at level 8 unless 114277 links it to an exploit request.

**Limits**

- The request-layer rules match published indicator shapes. A changed exploit can avoid them. The process and file layers do not depend on the request shape.
- Requests that `http.sys` rejects go to the HTTPERR log, not the W3C log, and these rules don't read HTTPERR.
- Correlation is per agent: Wazuh's `if_matched_group` look-back only joins events from the same agent unless a rule sets `<global_frequency/>`. Collect the IIS log and Sysmon on the same server's agent, as shown above.
- Wazuh does not reuse an event that already fired a correlation of the same or higher level. If 114296 fired on an exploit request, a later read-back from that source stays at 114276 instead of escalating to 114277. The request already raised a level-15 alert.
- The agent streams EventChannel events at once but polls log files, and IIS buffers W3C logs for up to a minute. Process events often reach the manager before the request that caused them. That is why the request–process correlation exists in both directions.
- Endpoint protection can stop a step before Sysmon sees it. In some lab runs, Microsoft Defender blocked the emulator's download cradle as `Trojan:Win32/HijackIISServer.A` at process creation, so 114286 had nothing to match. Collect the Defender channel as shown above: Wazuh's stock rule 62123 then reports Defender's detection (event 1116).
- The memory-only payload that steals the machineKey (m15.dll) starts no process. Only the request layer and later activity show it.

### Integration Testing

The test suite has 32 synthetic cases: 23 that must end on an exact rule and level (two check that correlation does not escalate when it should not), and 9 negative controls that must not raise a NemesIIS alert. A negative control passes only if a stock base rule still matched, so a decoding failure can't pass as silence. There are three ways to run it:

```sh
# 1. Docker only: a disposable Wazuh 4.14.11 manager container
tests/docker-replay.sh

# 2. On a test manager with the rules installed (copy tests/ there first)
sudo python3 tests/replay.py --eventchannel-testmode

# 3. On the optional AWS lab (see docs/LAB.md)
lab/aws/lab.sh replay
```

`wazuh-logtest` cannot decode raw EventChannel events. `--eventchannel-testmode` does what Wazuh's own `runtests.py` does: it points base rule 60000 at the JSON decoder for the run and restores the file afterwards. Use it on a test manager only.

Sysmon fixtures double every backslash, because the live EventChannel decoder keeps JSON escaping and a real path field reads `C:\\Windows\\Temp`. Fixtures with single backslashes pass logtest but describe events that never occur.

The [hands-on lab](docs/LAB.md) proves the live path on any Wazuh 4.x manager and any Windows machine that runs IIS, whether a local VM or a cloud instance. Three PowerShell scripts set up the endpoint and run a harmless emulator that reproduces the published post-exploitation telemetry; `tests/alerts.py` lists what the manager raised:

```powershell
lab\windows\install-prereqs.ps1 -Manager <manager-address>   # IIS + ASP.NET 4.8, Sysmon, Wazuh agent
lab\windows\setup-endpoint.ps1                               # Sysmon config, agent log sources, emulator page
lab\windows\run-emulation.ps1                                # generate the telemetry
```

An optional [AWS version](docs/LAB.md#appendix-the-aws-lab) builds the same lab with one command and runs these same scripts.

Recorded on Wazuh 4.14.11 ([full results](tests/results-wazuh-4.14.11.txt)):

- **Reproducible:** a fresh copy of this repository on a brand-new manager and Windows Server 2022 endpoint, following [docs/LAB.md](docs/LAB.md) step by step, gets 32/32 in logtest and 10-11 NemesIIS rules firing live right after `lab.sh emulate`, including the read-back and request-to-process correlations.
- **Docker:** `tests/docker-replay.sh` passes 32/32 in a disposable `wazuh/wazuh-manager:4.14.11` container.
- **Live coverage:** 15 of the 17 rules fired from real endpoint events across all runs. The other two (114282, 114285) are covered by logtest, and the results file says why each did not fire live.
- **Live negative controls:** the first-request C# compile of the emulator (`w3wp.exe` → `csc.exe`) and normal page requests raised no NemesIIS alert.

### Sources

- [Searchlight Cyber: NemesIIS research](https://www.slcyber.io/research/nemesiis)
- [Huntress: Exploitation of NemesIIS targets IIS servers running ASP.NET](https://www.huntress.com/blog/nemesiis-exploitation-iis-aspnet)
- [Arctic Wolf: NemesIIS exploited within hours of disclosure](https://arcticwolf.com/resources/blog/nemesiis-cve-2026-142748-unauthenticated-remote-code-execution-in-asp-net-on-net-framework-exploited/)
- [Qualys: find and fix exploited ASP.NET servers](https://blog.qualys.com/vulnerabilities-threat-research/2026/12/09/nemesiis-cve-2026-142748-find-and-fix-exploited-asp-net-servers-now)
- [Wazuh ruleset testing (runtests.py)](https://github.com/wazuh/wazuh/tree/main/ruleset/testing)
