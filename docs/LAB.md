# Lab: detecting NemesIIS with Wazuh

This lab walks through building Wazuh detections for NemesIIS (CVE-2026-142748) from scratch, then proving they work on a real IIS server on AWS. By the end you will have written rules for three log sources, tested them with `wazuh-logtest`, and watched live alerts arrive from a Windows endpoint.

**Time:** about 1 hour, of which 20 minutes is waiting for installs.
**Cost:** two `m7i-flex.large` instances, about $0.30 per hour in total. Both are eligible on the AWS Free plan. Delete the stack when you finish (step 7).
**Safety:** nothing in this lab exploits CVE-2026-142748. The Windows endpoint runs an emulator that reproduces the *telemetry* of a published intrusion using fixed, harmless commands. The exploit-shaped request lines are replayed into a log file instead of being sent to IIS.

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

## 2. Build the lab on AWS

You need:

- **bash and Python 3.** macOS and Linux have both. On Windows, use WSL.
- **AWS CLI v2 with working credentials.** Run `aws login`, or use any profile you already have (`export AWS_PROFILE=...`). Check with `aws sts get-caller-identity`.
- **A region and 4 free vCPUs.** `lab.sh` uses `eu-north-1` unless you set `AWS_REGION`. The two `m7i-flex.large` instances use 4 vCPUs of your account's EC2 "Running On-Demand Standard instances" quota, which is 8 on many new accounts. Both instance types are eligible on the AWS Free plan.

Nothing else: no SSH key, no RDP client, no Session Manager plugin.

```sh
curl -s https://checkip.amazonaws.com          # your public IP
lab/aws/lab.sh up 203.0.113.10/32              # use your IP; about 5 minutes, prints the dashboard URL
lab/aws/lab.sh wait                            # about 15-20 minutes while Wazuh and the endpoint install
lab/aws/lab.sh password                        # dashboard URL and the generated admin password
```

[`lab/aws/nemesiis-lab.yaml`](../lab/aws/nemesiis-lab.yaml) creates an isolated VPC with:

- **nemesiis-lab-manager**: Ubuntu 24.04 with the Wazuh all-in-one install (indexer, manager, dashboard). Port 443 is open to your IP only.
- **nemesiis-lab-endpoint**: Windows Server 2022 with IIS and ASP.NET 4.8, Sysmon and the Wazuh agent. No inbound ports at all.

Neither instance has SSH or RDP. `lab.sh` runs every command through AWS Systems Manager. Read it: each subcommand is a few lines and shows exactly what runs where.

Sign in to the dashboard as `admin` with the password that `lab.sh password` prints. The certificate is self-signed, so your browser will warn once.

**If `wait` doesn't finish within 30 minutes**, read the setup logs. Open the instance in the EC2 console and use **Connect → Session Manager**:

- Manager: `/var/log/nemesiis-lab-setup.log`
- Endpoint: `C:\nemesiis-lab-setup.log`

Most failures are a download that timed out. `lab.sh down` and `lab.sh up` again start from a clean slate.

## 3. Know your fields

Before writing a rule, find out what the decoder gives you. Run `wazuh-logtest` on the manager and paste an IIS line:

```text
2026-12-09 14:02:11 10.0.0.5 GET /nemesiis-probe.aspx - 443 - 203.0.113.7 - - 404 0 0 15
```

Phase 2 shows the stock decoder `web-accesslog-iis-default` and its fields: `action` (the method), `url` (the path, a space, then the query), `srcip`, `user_agent` and `id` (the status code). Note two quirks:

- IIS logs the decoded path, with spaces written as `+`. Match `Shared\+Sub\+New`, not `Shared Sub New`.
- `url` contains no `?`. The path and query are separated by a space.

Sysmon events arrive as JSON with fields under `win.eventdata`: `image`, `parentImage`, `commandLine` and `targetFilename`. The values contain single backslashes.

## 4. Write the rules

Open [`ruleset/rules/nemesiis_rules.xml`](../ruleset/rules/nemesiis_rules.xml) alongside this section. Three decisions shape every rule in it.

### 4.1 Pick the right parent

A custom rule must hang off the stock rule that already claims the event:

| Events | Parent | Why |
| --- | --- | --- |
| IIS access log | `31100` | Every decoder with type `web-log` lands in 31100 |
| Sysmon Event 1 | `61603` | Sysmon base rule for event ID 1 |
| Sysmon Event 11 | `61613` | Sysmon base rule for event ID 11 |

### 4.2 Check where your rule lands with `wazuh-logtest -v`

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

### 4.3 Match the value the live decoder produces

```xml
<field name="win.eventdata.targetFilename" type="pcre2">(?i)\\\\Windows\\\\Temp\\\\o_[a-z0-9]{6}\.txt$</field>
```

The EventChannel decoder keeps the event's JSON escaping, so a live `targetFilename` reads `C:\\Windows\\Temp\\o_lab001.txt`, with two backslashes between segments. In PCRE2, `\\\\` matches those two. The stock Sysmon rules (`0830-sysmon_id_11.xml`) do the same.

This lab learned it the hard way. The first fixtures used single backslashes, every logtest case passed, and then rule 114292 stayed silent on the live endpoint. Patterns anchored on one backslash, such as `\\w3wp\.exe$`, worked either way, which hid the problem. `tests/cases.py` now doubles every backslash in Sysmon fixtures so they match what the endpoint sends. **If a rule passes logtest but stays silent live, compare your fixture with the real event first.** The `data.win` object of any stock alert on the same event shows the decoded fields, and `archives.json` has every event once `<logall_json>yes</logall_json>` is set on the manager.

Use `negate="yes"` on a second `field` with the same name to carve out known noise. Rules 114284 and 114285 do this so that `Crypto\RSA\MachineKeys` lookups, which are about certificate private keys and not ASP.NET, don't match `machineKey`.

### 4.4 Correlate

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

## 5. Test with logtest

Install the rules and run the suite:

```sh
lab/aws/lab.sh rules     # copies the rules, runs wazuh-analysisd -t, restarts the manager
lab/aws/lab.sh replay    # 32 cases through wazuh-logtest
```

[`tests/cases.py`](../tests/cases.py) holds every case as plain data: the log lines and the rule and level the last line must produce, or `None` for a negative control. Negative controls are as important as detections. They prove that a normal page, a legitimate cookieless session, an ASP.NET C# compile (`csc.exe`), an admin running `whoami`, and Web Deploy publishing a page stay quiet.

Raw EventChannel events can't go through `wazuh-logtest`, so `replay.py --eventchannel-testmode` temporarily points rule 60000 at the JSON decoder, the same trick Wazuh's own `runtests.py` uses, and restores it afterwards. It rewrites the file in place. An earlier version restored it with a copy, which left it owned by `root:root`. `wazuh-analysisd` could no longer read it, every Windows rule disappeared, and the negative controls "passed" because nothing matched at all. A negative control now passes only if a stock base rule matched.

Add a case of your own: copy a line in `cases.py`, change it, and run `lab/aws/lab.sh replay` again.

No AWS account? Sections 3 to 5 also work with Docker alone. `tests/docker-replay.sh` starts a throwaway `wazuh/wazuh-manager` container with the rules mounted and runs the same suite. To explore interactively with `wazuh-logtest -v`, start your own container:

```sh
docker run -d --name wz -v "$PWD/ruleset/rules/nemesiis_rules.xml:/var/ossec/etc/rules/nemesiis_rules.xml:ro" wazuh/wazuh-manager:4.14.11
docker exec -it wz /var/ossec/bin/wazuh-logtest -v     # paste a log line; wait a minute after start
docker rm -f wz
```

## 6. Live fire

```sh
lab/aws/lab.sh endpoint  # Sysmon config, agent log sources, emulator page
lab/aws/lab.sh emulate   # generate the telemetry
lab/aws/lab.sh alerts    # what the manager raised
```

`emulate` does three things on the endpoint:

- **A.** Sends real requests to IIS: a scanner probe, an output read-back and normal traffic.
- **B.** Appends the exploit-shaped request lines from [`tests/fixtures/iis-replay.log`](../tests/fixtures/iis-replay.log) to a file the agent reads with `log_format iis`. This exercises the request rules and correlation rule 114277 without sending exploit traffic.
- **C.** Walks [`lab/windows/emulate.aspx`](../lab/windows/emulate.aspx) through five steps. Each one makes `w3wp.exe` do what published intrusions did: start `whoami.exe`, run `cmd.exe` with the `NEMESIIS-RCE` marker and an `o_lab001.txt` redirect, search for `machineKey`, download a file with PowerShell (from `localhost` only), and write an inert `_vti_1ab2c3.aspx`. The page accepts no command input and answers local requests only.

In the dashboard, open **Threat Hunting** and filter on `rule.groups: nemesiis`. What to look for:

- **Correlation.** Expect level-15 alerts from 114295 or 114296, and which one varies between runs. If the manager receives the replayed exploit requests first, the `whoami.exe` and `findstr.exe` steps arrive as 114295 instead of 114280 and 114284. If the process events win the race, which happened in one of the recorded runs, the exploit requests arrive as 114296 instead of 114271–114273. Either way the incident gets a level-15 alert. Run `lab.sh alerts` again after a minute if the request-layer alerts are not there yet.
- **A live negative control.** The first request to `emulate.aspx` makes ASP.NET compile it: `w3wp.exe` starts `csc.exe`, and no NemesIIS rule fires.
- **Defender gets there first.** The `cradle` step returns HTTP 500. Microsoft Defender detects the emulator's download cradle as `Trojan:Win32/HijackIISServer.A`: on the first run it removes it, and on later runs it blocks it at process creation, before Sysmon logs anything. 114286 then has nothing to match, but Wazuh's **stock** rule 62123 reports the Defender detection because the lab collects the `Windows Defender/Operational` channel. Layered telemetry covers a step your own rule can't see. Don't disable Defender to make the demo complete. That teaches the wrong lesson.

The recorded runs are in [`tests/results-wazuh-4.14.11.txt`](../tests/results-wazuh-4.14.11.txt). Clean-room runs of exactly these steps fired 10-11 NemesIIS rules. Across all runs, 15 of the 17 fired from live events, and the file explains the other two.

## 7. Clean up

```sh
lab/aws/lab.sh down
```

This deletes the stack: both instances, their disks, the VPC and the IAM role.

## Exercises

1. **Tune a false positive.** Your app legitimately runs `cmd.exe /c C:\apps\report.bat` from `w3wp.exe`. Write a level-0 child of 114280 that silences that one command line and nothing else. Add a positive and a negative case for it.
2. **Read HTTPERR.** Requests that `http.sys` rejects never reach the W3C log. Add a `localfile` for `C:\Windows\System32\LogFiles\HTTPERR\httperr*.log`, find out which decoder claims it, and write a rule for `aspnet_webadmin` in it.
3. **IOC lists.** Put the published C2 addresses in a CDB list and alert on Sysmon Event 3 network connections to them. Decide how you will keep the list fresh, and when you will retire it.
