#!/usr/bin/env python3
"""Summarise NemesIIS alerts on a Wazuh manager.

Run on the manager after the emulation:
    sudo python3 tests/alerts.py              # last 30 minutes
    sudo python3 tests/alerts.py --minutes 120

Reads /var/ossec/logs/alerts/alerts.json, so it needs no dashboard or API
credentials. Wazuh's stock Windows Defender rules (62123, 62124) are listed too:
in the lab, Defender blocks one emulation step before Sysmon sees it.
"""
import argparse
import json
from datetime import datetime, timedelta, timezone

DEFENDER = {'62123', '62124'}


def main():
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument('--minutes', type=int, default=30, help='look back this far (default 30)')
    ap.add_argument('--file', default='/var/ossec/logs/alerts/alerts.json')
    args = ap.parse_args()
    since = datetime.now(timezone.utc) - timedelta(minutes=args.minutes)

    seen = {}
    with open(args.file, encoding='utf-8', errors='replace') as fh:
        for line in fh:
            try:
                a = json.loads(line)
                ts = datetime.strptime(a['timestamp'], '%Y-%m-%dT%H:%M:%S.%f%z')
            except (ValueError, KeyError):
                continue
            r = a.get('rule', {})
            if ts < since or not ('nemesiis' in r.get('groups', []) or r.get('id') in DEFENDER):
                continue
            key = (int(r['id']), r['level'], r['description'])
            seen.setdefault(key, []).append(a.get('agent', {}).get('name', '?'))

    for (rid, lvl, desc), agents in sorted(seen.items()):
        print(f'{rid:<7} L{lvl:<3} x{len(agents):<3} {agents[-1]:<16} {desc[:95]}')
    nem = {k[0] for k in seen if str(k[0]) not in DEFENDER}
    print(f'{len(nem)} distinct NemesIIS rule IDs in the last {args.minutes} minutes')


if __name__ == '__main__':
    main()
