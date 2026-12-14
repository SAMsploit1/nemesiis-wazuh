# Lab: detecting NemesIIS with Wazuh

This lab walks through building Wazuh detections for NemesIIS (CVE-2026-142748) from scratch, then proving they work on a real IIS server. By the end you will have written rules for three log sources, tested them with `wazuh-logtest`, and watched live alerts arrive from a Windows endpoint.

It runs on whatever you already have: any Wazuh 4.x manager and any Windows machine that can run IIS, on a laptop hypervisor, an on-premises cluster or any cloud. There is also a Docker-only path for the rules, and an optional one-command version on AWS.

**Safety:** nothing in this lab exploits CVE-2026-142748. The Windows endpoint runs an emulator that reproduces the *telemetry* of a published intrusion using fixed, harmless commands. The exploit-shaped request lines are replayed into a log file instead of being sent to IIS. Use a lab machine for the endpoint: the setup replaces its Sysmon configuration and adds a test page.

---

## 1. The attack, from a defender's view

An attacker sends crafted requests to any ASP.NET page. The path mixes a cookieless session token like `/(X(A))/`, typographic quotes or line separators, and either `/.../` traversal into `Windows/WinSxS/...aspnet_webadmin.../default.aspx` or .NET code such as `Shared Sub New`. ASP.NET compiles the injected code inside the IIS worker process, `w3wp.exe`. From there, published intrusions show:

1. `w3wp.exe` starts `vbc.exe` to compile the payload.
2. `w3wp.exe` starts `cmd.exe`, `whoami.exe` or PowerShell, often with markers like `NEMESIIS-RCE:` and output redirected to `C:\Windows\TEMP\o_<6 chars>.txt`.
3. The attacker requests `/o_<6 chars>.txt`, or similar, to read the output.
4. They search for the ASP.NET machineKey, drop web shells such as `aspnet_client\_vti_<6 hex>.aspx`, and pull second-stage tools with download cradles.

Each step leaves evidence in a different place:

| Step | Evidence | Wazuh source |
| --- | --- | --- |
| Exploit request, output read-back | IIS W3C log line | `localfile` with `log_format iis` |
| Child processes, machineKey search, cradle | Sysmon Event 1 | `localfile` with `log_format eventchannel` |
| Web shell, output file | Sysmon Event 11 | same |

Detecting all three matters. Request shapes change between exploit versions. What the attacker does next changes much less.

## 2. Choose your lab

| Path | You need | Covers |
| --- | --- | --- |
| **A. Rules only** | Docker on any OS | Sections 4–6: fields, rule writing, the 32-case logtest suite |
| **B. Your own lab** | A Wazuh 4.x manager and a Windows machine with IIS | Everything, including live alerts (sections 3–8) |
| **C. AWS, one command** | An AWS account and the AWS CLI | Everything; builds path B for you and tears it down afterwards |

**Path B in detail.**

- **Manager:** any Wazuh 4.x manager you can open a shell on: an existing deployment, the [all-in-one install](https://documentation.wazuh.com/current/quickstart.html), the [Docker single-node stack](https://documentation.wazuh.com/current/deployment-options/docker/wazuh-container.html) or the [virtual machine (OVA)](https://documentation.wazuh.com/current/deployment-options/virtual-machine/virtual-machine.html). The recorded results are from 4.14.11. On Wazuh Cloud you can add the rules through the dashboard (section 3) and run the test suite with Docker.
- **Endpoint:** a Windows machine that can run IIS with ASP.NET 4.8, as a VM on Hyper-V, VMware, VirtualBox or Proxmox, or an instance on Azure, Google Cloud or AWS. The recorded results are from Windows Server 2022. `install-prereqs.ps1` also handles Windows 10 and 11 (IIS as an optional feature), which has not been tested.
- **Network:** the endpoint must reach the manager on 1514/tcp (events) and 1515/tcp (enrolment). Nothing has to reach the endpoint.

**Path C.** [`lab/aws/lab.sh`](../lab/aws/lab.sh) creates a manager and a bare Windows Server 2022 endpoint, then runs the same scripts and commands as path B over AWS Systems Manager. See [Appendix: the AWS lab](#appendix-the-aws-lab).

## 3. Set up the manager

Get the repository onto the manager (`git clone https://github.com/SAMsploit1/nemesiis-wazuh.git`), check that rule IDs 114270–114299 are free, and install the rules:

```sh
sudo grep -RlE 'id="1142[7-9][0-9]"' /var/ossec/etc/rules/        # should print nothing
sudo install -m 660 -o wazuh -g wazuh ruleset/rules/nemesiis_rules.xml /var/ossec/etc/rules/
sudo /var/ossec/bin/wazuh-analysisd -t && sudo systemctl restart wazuh-manager
```

With the Docker single-node stack, copy the file into the manager container (`docker cp`), run the same commands there (`docker exec -it $(docker ps -qf name=wazuh.manager) bash`), and restart with `/var/ossec/bin/wazuh-control restart`. Without shell access, open **Server management → Rules → Manage rules files → Add new rules file** in the dashboard, paste the file, save, and restart the manager when the dashboard asks.

## 4. Know your fields

Before writing a rule, find out what the decoder gives you. Run `wazuh-logtest` on the manager and paste an IIS line:

```text
2026-12-09 14:02:11 10.0.0.5 GET /nemesiis-probe.aspx - 443 - 203.0.113.7 - - 404 0 0 15
```

Phase 2 shows the stock decoder `web-accesslog-iis-default` and its fields: `action` (the method), `url` (the path, a space, then the query), `srcip`, `user_agent` and `id` (the status code). Note three quirks:

- IIS logs the decoded path, with spaces written as `+`. Match `Shared\+Sub\+New`, not `Shared Sub New`.
- `url` contains no `?`. The path and query are separated by a space.
- The decoder's prematch only accepts `GET` and `POST` lines (`0380-windows_decoders.xml`). Requests with other methods reach no web rule at all.

Sysmon events arrive through the `windows_eventchannel` decoder with fields under `win.eventdata`: `image`, `parentImage`, `commandLine` and `targetFilename`. In these fields every backslash is doubled, `C:\\Windows\\Temp`; section 5.3 explains why that matters.

## 5. Write the rules

Open [`ruleset/rules/nemesiis_rules.xml`](../ruleset/rules/nemesiis_rules.xml) alongside this section. Three decisions shape every rule in it.

### 5.1 Pick the right parent

A custom rule must hang off the stock rule that already claims the event:

| Events | Parent | Why |
| --- | --- | --- |
| IIS access log | `31100` | Every decoder with type `web-log` lands in 31100 |
| Sysmon Event 1 | `61603` | Sysmon base rule for event ID 1 |
| Sysmon Event 11 | `61613` | Sysmon base rule for event ID 11 |

### 5.2 Check where your rule lands with `wazuh-logtest -v`

Wazuh walks the rule tree and follows the **first child that matches**. Don't guess which sibling wins: run `wazuh-logtest -v` and read the `Trying rule:` lines.

This lab's first version hung the request rules under 31100 only. They worked for the 400 and 404 test lines, but the output read-back with a 200 status never reached them:

```text
Trying rule: 31100 - Access log messages grouped.
    *Rule 31100 matched
Trying rule: 31108 - Ignored URLs (simple queries).
    *Rule 31108 matched
```

Stock rule 31108 claims every 2xx and 3xx request that is "simple". Its helper treats any URL without `?` as simple, and IIS URLs never contain one, so it claims every successful IIS request. An exploit request that returns 200 would have been missed too. The stock web rules already show the fix. Hang the rule under both:

```xml
<if_sid>31100, 31108</if_sid>
```

The suite now includes a WinSxS request answered with 200 so this can't regress.

### 5.3 Match the value the live decoder produces

```xml
<field name="win.eventdata.targetFilename" type="pcre2">(?i)\\\\Windows\\\\Temp\\\\o_[a-z0-9]{6}\.txt$</field>
```

The EventChannel decoder keeps the event's JSON escaping, so a live `targetFilename` reads `C:\\Windows\\Temp\\o_lab001.txt`, with two backslashes between segments. In PCRE2, `\\\\` matches those two. The stock Sysmon rules (`0830-sysmon_id_11.xml`) do the same.

This lab learned it the hard way. The first fixtures used single backslashes, every logtest case passed, and then rule 114292 stayed silent on the live endpoint. Patterns anchored on one backslash, such as `\\w3wp\.exe$`, worked either way, which hid the problem. `tests/cases.py` now doubles every backslash in Sysmon fixtures so they match what the endpoint sends. **If a rule passes logtest but stays silent live, compare your fixture with the real event first.** The `data.win` object of any stock alert on the same event shows the decoded fields, and `archives.json` has every event once `<logall_json>yes</logall_json>` is set on the manager.

Use `negate="yes"` on a second `field` with the same name to carve out known noise. Rules 114284 and 114285 do this so that `Crypto\RSA\MachineKeys` lookups, which are about certificate private keys and not ASP.NET, don't match `machineKey`.

### 5.4 Correlate

Rule 114277 fires when an output read-back follows an exploit request from the same IP:

```xml
<rule id="114277" level="14" timeframe="300">
  <if_sid>114276</if_sid>
  <if_matched_group>nemesiis_exploit_request</if_matched_group>
  <same_srcip />
  ...
```

`if_sid` places the rule in the tree, under the read-back. `if_matched_group` looks back over the last 300 seconds for any event that hit a rule in group `nemesiis_exploit_request`. Tagging the three exploit-request rules with that group lets one correlation rule cover all of them.

Two traps showed up in the live lab:

- **Arrival order.** The first live run sent the exploit requests, then the host activity, yet the manager received the `w3wp.exe → whoami.exe` event *first*. The agent streams EventChannel events immediately but polls log files, and in production IIS also buffers W3C logs for up to a minute. A "request, then process" rule alone will often miss. The ruleset correlates both ways: 114295 fires when the process event arrives second, and 114296 when the request arrives second.
- **Load order.** `if_matched_group` only tags rules that are already loaded when the correlation rule is parsed (`OS_MarkGroup` in `src/analysisd/rules_list.c`). 114296 at first sat above the process rules it looks back on, so it never fired. All correlation rules now sit in one block at the end of the file. Put every correlation rule after the rules it references.
- **Scope.** The look-back only joins events from the same agent, unless a rule sets `<global_frequency/>` (`Search_LastGroups` in `src/analysisd/eventinfo.c`). That is what you want here: the IIS log and Sysmon of one server share an agent.
- **No double escalation.** The same function skips an earlier event that already fired a correlation of the same or higher level. In the clean-room run, process events arrived first, so every exploit request fired 114296 (level 15), and the read-back that followed stayed at 114276 instead of 114277. The suite has a case that pins this down, so a change in Wazuh's behaviour would show up as a test failure.

## 6. Test with logtest

Run the suite wherever your rules are:

```sh
tests/docker-replay.sh                                  # any machine with Docker: disposable manager container
sudo python3 tests/replay.py --eventchannel-testmode    # on a test manager with the rules installed
```

[`tests/cases.py`](../tests/cases.py) holds every case as plain data: the log lines and the rule and level the last line must produce, or `None` for a negative control. Negative controls are as important as detections. They prove that a normal page, a legitimate cookieless session, an ASP.NET C# compile (`csc.exe`), an admin running `whoami`, and Web Deploy publishing a page stay quiet.

Raw EventChannel events can't go through `wazuh-logtest`, so `replay.py --eventchannel-testmode` temporarily points rule 60000 at the JSON decoder, the same trick Wazuh's own `runtests.py` uses, and restores it afterwards. It rewrites the file in place. An earlier version restored it with a copy, which left it owned by `root:root`. `wazuh-analysisd` could no longer read it, every Windows rule disappeared, and the negative controls "passed" because nothing matched at all. A negative control now passes only if a stock base rule matched.

Add a case of your own: copy a line in `cases.py`, change it, and run the suite again.

To explore interactively with `wazuh-logtest -v` without a manager of your own, start a container with the rules mounted:

```sh
docker run -d --name wz -v "$PWD/ruleset/rules/nemesiis_rules.xml:/var/ossec/etc/rules/nemesiis_rules.xml:ro" wazuh/wazuh-manager:4.14.11
docker exec -it wz /var/ossec/bin/wazuh-logtest -v     # paste a log line; wait a minute after start
docker rm -f wz
```

## 7. Set up the Windows endpoint

Get the repository onto the endpoint, with `git clone` or **Code → Download ZIP** on GitHub, and open PowerShell **as Administrator** in its folder. Then:

```powershell
# IIS with ASP.NET 4.8, Sysmon, and a Wazuh agent enrolled with your manager.
# Anything already installed is kept; use your manager's version for -WazuhVersion.
powershell -ExecutionPolicy Bypass -File lab\windows\install-prereqs.ps1 -Manager 192.0.2.10 -WazuhVersion 4.14.11

# Sysmon configuration, agent log sources, and the emulator page.
powershell -ExecutionPolicy Bypass -File lab\windows\setup-endpoint.ps1
```

[`setup-endpoint.ps1`](../lab/windows/setup-endpoint.ps1) does four things, each worth reading before you run it:

- Applies [`sysmon-nemesiis.xml`](../lab/windows/sysmon-nemesiis.xml) to the installed Sysmon: every process creation, plus file creation for server-side scripts and `C:\Windows\Temp\o_*`.
- Adds the agent's log sources: Sysmon, Microsoft Defender, the IIS W3C log of site 1 (`-SiteId` for another site) and the replay file used in section 8.
- Makes one request to IIS so today's log file exists, restarts the agent and waits until it has reconnected. Logcollector reads a file it discovers later from its end, and events written while the agent restarts are lost: two reasons the first live run in this lab missed alerts.
- Deploys [`emulate.aspx`](../lab/windows/emulate.aspx) under `/lab/` and lets the application pool write to `aspnet_client`.

The endpoint should now show as active under **Agents** in the dashboard.

## 8. Live fire

On the endpoint, in the same elevated PowerShell:

```powershell
powershell -ExecutionPolicy Bypass -File lab\windows\run-emulation.ps1
```

Then, on the manager:

```sh
sudo python3 tests/alerts.py            # NemesIIS and Defender alerts from the last 30 minutes
```

`run-emulation.ps1` does three things on the endpoint:

- **A.** Sends real requests to IIS: a scanner probe, an output read-back and normal traffic.
- **B.** Appends the exploit-shaped request lines from [`tests/fixtures/iis-replay.log`](../tests/fixtures/iis-replay.log) to a file the agent reads with `log_format iis`. This exercises the request rules and correlation rule 114277 without sending exploit traffic.
- **C.** Walks [`lab/windows/emulate.aspx`](../lab/windows/emulate.aspx) through five steps. Each one makes `w3wp.exe` do what published intrusions did: start `whoami.exe`, run `cmd.exe` with the `NEMESIIS-RCE` marker and an `o_lab001.txt` redirect, search for `machineKey`, download a file with PowerShell (from `localhost` only), and write an inert `_vti_1ab2c3.aspx`. The page accepts no command input and answers local requests only.

In the dashboard, open **Threat Hunting** and filter on `rule.groups: nemesiis`. What to look for:

- **Correlation.** Expect level-15 alerts from 114295 or 114296, and which one varies between runs. If the manager receives the replayed exploit requests first, the `whoami.exe` and `findstr.exe` steps arrive as 114295 instead of 114280 and 114284. If the process events win the race, which happened in one of the recorded runs, the exploit requests arrive as 114296 instead of 114271–114273. Either way the incident gets a level-15 alert. IIS can buffer its log for up to a minute, so run `alerts.py` again after a minute if the request-layer alerts are not there yet.
- **A live negative control.** The first request to `emulate.aspx` makes ASP.NET compile it: `w3wp.exe` starts `csc.exe`, and no NemesIIS rule fires.
- **Defender may get there first.** Microsoft Defender detects the emulator's download cradle as `Trojan:Win32/HijackIISServer.A`, but when it acts varies between runs. Sometimes it blocks the process at creation: the `cradle` step returns HTTP 500, Sysmon logs nothing and 114286 has nothing to match. Sometimes the process starts, Sysmon records it, and it arrives as 114286 or as correlation 114295. Either way Wazuh's **stock** rule 62123 reports the detection (Defender event 1116), because the lab collects the `Windows Defender/Operational` channel. Layered telemetry covers a step your own rule may not see. Don't disable Defender to make the demo complete. That teaches the wrong lesson.

The recorded runs are in [`tests/results-wazuh-4.14.11.txt`](../tests/results-wazuh-4.14.11.txt). Clean-room runs of exactly these steps fired 10-11 NemesIIS rules. Across all runs, 15 of the 17 fired from live events, and the file explains the other two.

## 9. Clean up

On the endpoint, remove the test page and the lab log sources:

```powershell
Remove-Item C:\inetpub\wwwroot\lab -Recurse -Force
# then delete the block between "<!-- nemesiis-lab log sources -->" and its </ossec_config> in
# C:\Program Files (x86)\ossec-agent\ossec.conf, and Restart-Service WazuhSvc
```

Better, delete the VM. Keep the rules on the manager if you run IIS in production.

## Exercises

1. **Tune a false positive.** Your app legitimately runs `cmd.exe /c C:\apps\report.bat` from `w3wp.exe`. Write a level-0 child of 114280 that silences that one command line and nothing else. Add a positive and a negative case for it.
2. **Read HTTPERR.** Requests that `http.sys` rejects never reach the W3C log. Add a `localfile` for `C:\Windows\System32\LogFiles\HTTPERR\httperr*.log`, find out which decoder claims it, and write a rule for `aspnet_webadmin` in it.
3. **IOC lists.** Put the published C2 addresses in a CDB list and alert on Sysmon Event 3 network connections to them. Decide how you will keep the list fresh, and when you will retire it.

## Appendix: the AWS lab

If you have an AWS account, [`lab/aws/lab.sh`](../lab/aws/lab.sh) builds path B for you and tears it down afterwards. It needs bash, Python 3 and the AWS CLI v2 with working credentials (`aws login`, or any profile via `AWS_PROFILE`). Nothing else: no SSH key, no RDP client, no Session Manager plugin.

```sh
lab/aws/lab.sh up "$(curl -s https://checkip.amazonaws.com)/32"   # about 5 minutes
lab/aws/lab.sh wait       # about 10 minutes while Wazuh installs
lab/aws/lab.sh password   # dashboard URL and the generated admin password
lab/aws/lab.sh rules      # section 3
lab/aws/lab.sh replay     # section 6
lab/aws/lab.sh endpoint   # section 7: install-prereqs.ps1, then setup-endpoint.ps1
lab/aws/lab.sh emulate    # section 8: run-emulation.ps1
lab/aws/lab.sh alerts     # section 8: tests/alerts.py
lab/aws/lab.sh down       # delete everything
```

[`nemesiis-lab.yaml`](../lab/aws/nemesiis-lab.yaml) creates an isolated VPC with a Wazuh all-in-one manager on Ubuntu 24.04, reachable on 443 from your IP only, and a bare Windows Server 2022 endpoint with no inbound ports. Every command runs through AWS Systems Manager; each `lab.sh` subcommand is a few lines and shows exactly what runs where.

- **Cost:** two `m7i-flex.large` instances, about $0.30 per hour in total, eligible on the AWS Free plan. They use 4 vCPUs of your EC2 on-demand quota. `lab.sh` uses `eu-north-1` unless you set `AWS_REGION`.
- **If `wait` doesn't finish within 30 minutes:** open the manager in the EC2 console, use **Connect → Session Manager**, and read `/var/log/nemesiis-lab-setup.log`. Most failures are a download that timed out; `lab.sh down` and `lab.sh up` start from a clean slate.
