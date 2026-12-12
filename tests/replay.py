#!/usr/bin/env python3
"""Replay the synthetic NemesIIS cases through wazuh-logtest on a manager.

Run as root on a Wazuh 4.x manager with ruleset/rules/nemesiis_rules.xml
installed in /var/ossec/etc/rules/.

wazuh-logtest cannot decode raw EventChannel events, so Sysmon cases need
--eventchannel-testmode. Like Wazuh's own ruleset/testing/runtests.py, it
points base rule 60000 at the JSON decoder for the run and restores the
original file afterwards. Use it on a test manager only.
"""

import argparse
import re
import subprocess
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from cases import CASES  # noqa: E402

WIN_BASE = Path("/var/ossec/ruleset/rules/0575-win-base_rules.xml")
NEMESIIS_IDS = range(114270, 114300)


def eventchannel_testmode():
    """Switch rule 60000 to decoded_as json. Returns the original bytes.

    The file is rewritten in place, never replaced, so it keeps its owner
    (root:wazuh). A root-owned copy would be unreadable to wazuh-analysisd.
    """
    original = WIN_BASE.read_bytes()
    text = original.decode()
    patched = re.sub(
        r'(<rule id="60000"[^>]*>)\s*<category>ossec</category>\s*<decoded_as>windows_eventchannel</decoded_as>',
        r"\1\n    <decoded_as>json</decoded_as>", text, count=1)
    if patched == text:
        sys.exit("rule 60000 not in the expected form; refusing to patch")
    WIN_BASE.write_text(patched)
    return original


def last_result(output):
    """Rule id, level and alert flag of the last event in a logtest run."""
    block = output.rsplit("**Phase 1", 1)[-1]
    match = re.search(r"id: '(\d+)'\s+level: '(\d+)'", block)
    rule = tuple(map(int, match.groups())) if match else None
    return rule, "Alert to be generated" in block


def main():
    parser = argparse.ArgumentParser(description=__doc__,
                                     formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--eventchannel-testmode", action="store_true",
                        help="temporarily decode Sysmon JSON events (test managers only)")
    parser.add_argument("--logtest", default="/var/ossec/bin/wazuh-logtest")
    parser.add_argument("-v", "--verbose", action="store_true", help="print logtest output on failure")
    args = parser.parse_args()

    original = eventchannel_testmode() if args.eventchannel_testmode else None
    failures = 0
    try:
        for name, events, expected in CASES:
            if original is None and any(e.startswith("{") for e in events):
                print(f"SKIP {name}: needs --eventchannel-testmode")
                continue
            result = subprocess.run([args.logtest], input="\n".join(events) + "\n",
                                    text=True, stdout=subprocess.PIPE,
                                    stderr=subprocess.STDOUT, timeout=120)
            rule, alerted = last_result(result.stdout)
            if expected:
                passed = rule == expected and alerted
            else:
                # A stock base rule must still match, or decoding is broken.
                passed = rule is not None and rule[0] not in NEMESIIS_IDS
            failures += not passed
            print(f"{'PASS' if passed else 'FAIL'} {name}: rule={rule} expected={expected}")
            if not passed and args.verbose:
                print(result.stdout)
    finally:
        if original is not None:
            WIN_BASE.write_bytes(original)
    total = len(CASES)
    print(f"{total - failures}/{total} passed" if original is not None else
          f"{failures} failures (Sysmon cases skipped)")
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())
