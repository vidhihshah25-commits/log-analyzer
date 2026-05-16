#!/usr/bin/env python3
import re
import sys
import csv
from collections import defaultdict
from datetime import datetime

FAILED_LOGIN_RE = re.compile(r"Failed password for (invalid user )?(\S+) from (\S+)")
INVALID_USER_RE = re.compile(r"Invalid user (\S+) from (\S+)")
SUDO_RE = re.compile(r"(\S+) : TTY=.* ; USER=(\S+) ; COMMAND=(.*)")
ACCEPTED_RE = re.compile(r"Accepted password for (\S+) from (\S+)")

def parse_log(filepath):
    failed = defaultdict(lambda: defaultdict(int))
    invalid_users = defaultdict(list)
    sudo_commands = []
    accepted = defaultdict(list)

    with open(filepath, errors="ignore") as f:
        for line in f:
            m = FAILED_LOGIN_RE.search(line)
            if m:
                user = m.group(2)
                ip = m.group(3)
                failed[ip][user] += 1
                continue

            m = INVALID_USER_RE.search(line)
            if m:
                user = m.group(1)
                ip = m.group(2)
                invalid_users[ip].append(user)
                continue

            m = SUDO_RE.search(line)
            if m:
                user = m.group(1)
                target = m.group(2)
                cmd = m.group(3)
                sudo_commands.append((user, target, cmd))
                continue

            m = ACCEPTED_RE.search(line)
            if m:
                user = m.group(1)
                ip = m.group(2)
                accepted[user].append(ip)

    return failed, invalid_users, sudo_commands, accepted

def color(text, color_code):
    return f"\033[{color_code}m{text}\033[0m"

def print_report(failed, invalid_users, sudo_commands, accepted, min_attempts=3):
    RED = "91"
    YELLOW = "93"
    GREEN = "92"

    print(color("\n=== Failed Login Attempts ===", YELLOW))
    for ip, users in sorted(failed.items()):
        total = sum(users.values())
        if total >= min_attempts:
            print(color(f"  [BRUTE-FORCE] {total} attempts from {ip}", RED))
            for user, count in sorted(users.items()):
                print(f"    user={user}: {count}x")

    print(color("\n=== Invalid Users ===", YELLOW))
    for ip, users in sorted(invalid_users.items()):
        print(color(f"  [INVALID USER] {', '.join(users)} from {ip}", RED))

    print(color("\n=== Sudo Commands ===", YELLOW))
    for user, target, cmd in sudo_commands[-10:]:
        print(f"  [{user}] sudo to {target}: {cmd}")

    print(color("\n=== Accepted Logins ===", GREEN))
    for user, ips in sorted(accepted.items()):
        for ip in ips:
            print(f"  {user} from {ip}")

def export_csv(failed, filepath):
    with open(filepath, "w", newline="") as f:
        w = csv.writer(f)
        w.writerow(["IP", "User", "Attempts"])
        for ip, users in sorted(failed.items()):
            for user, count in sorted(users.items()):
                w.writerow([ip, user, count])

def main():
    import argparse
    parser = argparse.ArgumentParser(description="Analyze auth logs")
    parser.add_argument("logfile", help="Path to auth.log")
    parser.add_argument("--csv", help="Export failed attempts to CSV")
    parser.add_argument("--min-attempts", type=int, default=3, help="Brute-force threshold")
    args = parser.parse_args()

    failed, invalid_users, sudo_commands, accepted = parse_log(args.logfile)
    print_report(failed, invalid_users, sudo_commands, accepted, args.min_attempts)

    if args.csv:
        export_csv(failed, args.csv)
        print(f"\nExported to {args.csv}")

if __name__ == "__main__":
    main()
