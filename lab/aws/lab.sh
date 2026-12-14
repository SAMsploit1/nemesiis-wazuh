#!/usr/bin/env bash
# One-command version of the NemesIIS lab on AWS, driven through Systems Manager
# (no SSH or RDP). It runs the same scripts and commands docs/LAB.md gives for
# any Wazuh manager and Windows machine, so a run here tests that path too.
#
#   lab/aws/lab.sh up <your-ip>/32  create the stack
#   lab/aws/lab.sh wait             wait for the Wazuh install and both instances
#   lab/aws/lab.sh password         print the dashboard URL and admin password
#   lab/aws/lab.sh rules            install the NemesIIS rules on the manager
#   lab/aws/lab.sh replay           run the logtest suite on the manager
#   lab/aws/lab.sh endpoint         IIS, Sysmon, Wazuh agent, log sources, emulator
#   lab/aws/lab.sh emulate          generate NemesIIS-shaped telemetry
#   lab/aws/lab.sh alerts [minutes] list NemesIIS alerts from the last 30 (or N) minutes
#   lab/aws/lab.sh down             delete the stack and everything in it
#
# Uses the current AWS credentials; set AWS_PROFILE / AWS_REGION as needed.
set -euo pipefail
cd "$(dirname "$0")/../.."
STACK=${STACK:-nemesiis-lab}
export AWS_REGION=${AWS_REGION:-eu-north-1}
WAZUH_VERSION=${WAZUH_VERSION:-4.14.11}   # agent version; must not be newer than the manager

output() {
  aws cloudformation describe-stacks --stack-name "$STACK" \
    --query "Stacks[0].Outputs[?OutputKey=='$1'].OutputValue" --output text
}

# run <instance-id> <linux|windows> <script>: run a script via SSM and print its output.
run() {
  local id=$1 os=$2 script=$3 doc params cid status
  doc=$([ "$os" = windows ] && echo AWS-RunPowerShellScript || echo AWS-RunShellScript)
  params=$(python3 -c 'import json,sys; print(json.dumps({"commands": [sys.stdin.read()], "executionTimeout": ["3600"]}))' <<<"$script")
  cid=$(aws ssm send-command --instance-ids "$id" --document-name "$doc" \
        --parameters "$params" --query Command.CommandId --output text)
  while :; do
    sleep 5
    status=$(aws ssm get-command-invocation --command-id "$cid" --instance-id "$id" \
             --query Status --output text 2>/dev/null || echo Pending)
    case $status in Pending|InProgress|Delayed) continue ;; esac
    break
  done
  aws ssm get-command-invocation --command-id "$cid" --instance-id "$id" \
    --query '[StandardOutputContent,StandardErrorContent]' --output text
  [ "$status" = Success ] || { echo "SSM command $cid: $status" >&2; return 1; }
}

# push_linux / push_windows <local-file> <remote-path>: emit a script line that writes the file.
push_linux()   { printf 'mkdir -p "%s"; echo %s | base64 -d > "%s"\n' "$(dirname "$2")" "$(base64 < "$1" | tr -d '\n')" "$2"; }
push_windows() { printf "[IO.File]::WriteAllBytes('%s', [Convert]::FromBase64String('%s'))\n" "$2" "$(base64 < "$1" | tr -d '\n')"; }

case ${1:-} in
  up)
    aws cloudformation create-stack --stack-name "$STACK" --capabilities CAPABILITY_IAM \
      --template-body file://lab/aws/nemesiis-lab.yaml \
      --parameters ParameterKey=AllowedCidr,ParameterValue="${2:?usage: up <your-ip>/32}"
    aws cloudformation wait stack-create-complete --stack-name "$STACK"
    output DashboardUrl ;;
  wait)
    M=$(output ManagerId); E=$(output EndpointId)
    for id in "$M" "$E"; do
      until [ "$(aws ssm describe-instance-information --filters Key=InstanceIds,Values="$id" \
                 --query 'length(InstanceInformationList)' --output text)" = 1 ]; do sleep 15; done
    done
    run "$M" linux 'until [ -f /root/wazuh-ready ]; do sleep 20; done; /var/ossec/bin/wazuh-control info | head -3'
    run "$E" windows '"endpoint reachable: " + (Get-CimInstance Win32_OperatingSystem).Caption' ;;
  password)
    echo "Dashboard: $(output DashboardUrl)   user: admin"
    run "$(output ManagerId)" linux "tar -O -xf /root/wazuh-install-files.tar wazuh-install-files/wazuh-passwords.txt | grep -A1 \"'admin'\" | sed -n \"s/.*indexer_password: //p\" | tr -d \"'\"" ;;
  rules)
    run "$(output ManagerId)" linux "$(push_linux ruleset/rules/nemesiis_rules.xml /var/ossec/etc/rules/nemesiis_rules.xml)
chown wazuh:wazuh /var/ossec/etc/rules/nemesiis_rules.xml && chmod 660 /var/ossec/etc/rules/nemesiis_rules.xml
/var/ossec/bin/wazuh-analysisd -t && systemctl restart wazuh-manager && echo 'rules installed, manager restarted'" ;;
  replay)
    run "$(output ManagerId)" linux "$(push_linux tests/cases.py /root/nemesiis-tests/cases.py)
$(push_linux tests/replay.py /root/nemesiis-tests/replay.py)
/var/ossec/bin/wazuh-control info -v
python3 -I /root/nemesiis-tests/replay.py --eventchannel-testmode" ;;
  endpoint)
    # Copy the checkout's lab\windows and tests\fixtures to C:\nemesiis-wazuh, then
    # run the two endpoint scripts from there, as docs/LAB.md does by hand.
    zip=$(python3 -c '
import base64, io, zipfile
buf = io.BytesIO()
with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as z:
    for f in ["lab/windows/install-prereqs.ps1", "lab/windows/setup-endpoint.ps1",
              "lab/windows/run-emulation.ps1", "lab/windows/emulate.aspx",
              "lab/windows/sysmon-nemesiis.xml", "tests/fixtures/iis-replay.log"]:
        z.write(f)
print(base64.b64encode(buf.getvalue()).decode())')
    run "$(output EndpointId)" windows "\$ErrorActionPreference = 'Stop'
[IO.File]::WriteAllBytes('C:\nemesiis-wazuh.zip', [Convert]::FromBase64String('$zip'))
Expand-Archive C:\nemesiis-wazuh.zip C:\nemesiis-wazuh -Force
& C:\nemesiis-wazuh\lab\windows\install-prereqs.ps1 -Manager $(output ManagerPrivateIp) -AgentName iis-lab01 -WazuhVersion $WAZUH_VERSION
& C:\nemesiis-wazuh\lab\windows\setup-endpoint.ps1" ;;
  emulate)
    run "$(output EndpointId)" windows '& C:\nemesiis-wazuh\lab\windows\run-emulation.ps1' ;;
  alerts)
    run "$(output ManagerId)" linux "$(push_linux tests/alerts.py /root/nemesiis-tests/alerts.py)
python3 -I /root/nemesiis-tests/alerts.py --minutes ${2:-30}" ;;
  down)
    aws cloudformation delete-stack --stack-name "$STACK"
    aws cloudformation wait stack-delete-complete --stack-name "$STACK"
    echo "stack $STACK deleted" ;;
  *) sed -n '2,14p' "$0"; exit 1 ;;
esac
