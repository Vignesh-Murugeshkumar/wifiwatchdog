import subprocess
import time
import argparse
import json
from collections import defaultdict
from datetime import datetime

def scan_once():
    cmd = ['netsh', 'wlan', 'show', 'networks', 'mode=bssid']
    output = subprocess.check_output(cmd, encoding='utf-8', errors='ignore')
    lines = output.splitlines()

    networks = []
    current = {}
    for line in lines:
        line = line.strip()
        if line.startswith("SSID"):
            if current:
                networks.append(current)
                current = {}
            current['ssid'] = line.split(":", 1)[1].strip()
        elif line.startswith("BSSID"):
            current['bssid'] = line.split(":", 1)[1].strip()
        elif "Signal" in line:
            signal_str = line.split(":", 1)[1].strip().replace('%', '')
            current['signal'] = int(signal_str)
        elif "Authentication" in line:
            auth = line.split(":", 1)[1].strip().lower()
            current['is_open'] = auth in ['open', 'none']
    if current:
        networks.append(current)
    return networks

def analyze(networks, prev_summary=None):
    summary = {}
    by_ssid = defaultdict(list)
    for n in networks:
        by_ssid[n['ssid']].append(n)

    open_networks = []
    suspicious = []

    for ssid, entries in by_ssid.items():
        opens = [e for e in entries if e['is_open']]
        if opens:
            open_networks.extend(opens)
        has_secured = any(not e['is_open'] for e in entries)
        if opens and has_secured and ssid != '':
            suspicious.append({
                'reason': 'mixed_security',
                'ssid': ssid,
                'details': entries
            })
        if len(entries) > 1:
            bssids = set(e['bssid'] for e in entries)
            if len(bssids) > 1:
                suspicious.append({
                    'reason': 'multiple_bssids',
                    'ssid': ssid,
                    'details': entries
                })

    if prev_summary:
        prev_open_ssids = set(s['ssid'] for s in prev_summary.get('open_networks', []))
        curr_open_ssids = set(e['ssid'] for e in open_networks)
        new_open = curr_open_ssids - prev_open_ssids
        if new_open:
            suspicious.append({'reason': 'new_open_appeared', 'ssids': list(new_open)})

    summary['total_found'] = len(networks)
    summary['open_networks'] = [{'ssid': e['ssid'], 'bssid': e['bssid'], 'signal': e['signal']} for e in open_networks]
    summary['suspicious'] = suspicious
    return summary

def print_report(summary, limit=3):
    ts = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    print(f"\n[{ts}] Scan report — {summary['total_found']} networks found")

    open_list = summary['open_networks'][:limit]
    if open_list:
        print(f"  Showing up to {limit} open networks:")
        for o in open_list:
            print(f"    - SSID: '{o['ssid']}'  BSSID: {o['bssid']}  signal: {o['signal']}")
    else:
        print("  No open networks detected.")

    suspicious_list = summary['suspicious'][:limit]
    if suspicious_list:
        print(f"  Showing up to {limit} suspicious cases:")
        for s in suspicious_list:
            print(f"    - {s['reason']}: {s.get('ssid') or s.get('ssids')}")
    else:
        print("  No suspicious cases flagged.")

def save_log(path, summary):
    line = json.dumps({
        'time': datetime.now().isoformat(),
        'summary': summary
    })
    with open(path, 'a') as f:
        f.write(line + "\n")

def main():
    parser = argparse.ArgumentParser(description="WiFi Watchdog - scan and flag suspicious WiFi")
    parser.add_argument('--monitor', '-m', type=int, default=0, help='Monitor interval in seconds (0 = single scan)')
    parser.add_argument('--log', '-l', type=str, default='', help='Log file to append JSON results')
    parser.add_argument('--limit', '-n', type=int, default=3, help='Max number of networks to display per category')
    args = parser.parse_args()

    prev_summary = None
    if args.monitor and args.monitor > 0:
        print(f"Starting WiFi Watchdog in monitor mode (interval {args.monitor}s). Press Ctrl+C to stop.")
        while True:
            nets = scan_once()
            summary = analyze(nets, prev_summary)
            print_report(summary, limit=args.limit)
            if args.log:
                save_log(args.log, summary)
            prev_summary = summary
            time.sleep(args.monitor)
    else:
        nets = scan_once()
        summary = analyze(nets, prev_summary)
        print_report(summary, limit=args.limit)
        if args.log:
            save_log(args.log, summary)

if __name__ == '__main__':
    main()