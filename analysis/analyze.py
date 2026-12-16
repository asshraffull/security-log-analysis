#!/usr/bin/env python3
"""
Security Log Analysis — defensive / educational detection on SYNTHETIC data.

Reads data/login_logs.csv and looks for patterns a security analyst would
flag for review:
  1. Failed-login bursts (many failures for one user+IP in a short window)
  2. Busy source IPs (many failures from one IP; many usernames = spraying-like)
  3. Unusual-hour logins (successful logins between 02:00 and 04:59)
  4. Success after many failures (possible guessed password — review first)
  5. Impossible-travel-like logins (country change within 60 minutes)

Python standard library only. Run from anywhere:
    python3 analysis/analyze.py
Writes analysis/insights.md and prints a summary.
"""

import csv
from collections import Counter, defaultdict
from datetime import datetime, timedelta
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parents[1]
DATA_FILE = PROJECT_ROOT / "data" / "login_logs.csv"
INSIGHTS_FILE = PROJECT_ROOT / "analysis" / "insights.md"

# Detection thresholds — simple, explainable rules (tune them and re-run!)
BURST_WINDOW_MIN = 15        # rolling window for a per user+IP burst
BURST_MIN_FAILURES = 10      # failures in that window to flag a burst
IP_WINDOW_MIN = 60           # rolling window for a busy source IP
IP_MIN_FAILURES = 15         # failures in that window to flag the IP
SPRAY_MIN_USERNAMES = 8      # distinct usernames => password-spraying-like
UNUSUAL_HOURS = {2, 3, 4}    # 02:00-04:59 local time
SUCCESS_AFTER_FAILURES = 10  # failures in the hour before a success
SUCCESS_LOOKBACK_MIN = 60
TRAVEL_WINDOW_MIN = 60       # country change faster than this is suspicious


def load_logs(path):
    """Read the CSV and parse timestamps into datetime objects."""
    rows = []
    with path.open(newline="", encoding="utf-8") as f:
        for row in csv.DictReader(f):
            row["dt"] = datetime.strptime(row["timestamp"], "%Y-%m-%d %H:%M:%S")
            rows.append(row)
    rows.sort(key=lambda r: r["dt"])
    return rows


def max_in_window(events, window_minutes):
    """Largest number of events inside any rolling window.

    `events` must be sorted by time. Returns (count, window_start, window_events).
    Two pointers slide through the list, so this stays fast even on big logs.
    """
    window = timedelta(minutes=window_minutes)
    best_count, best_start, best_events = 0, None, []
    left = 0
    for right, event in enumerate(events):
        while event["dt"] - events[left]["dt"] > window:
            left += 1
        count = right - left + 1
        if count > best_count:
            best_count = count
            best_start = events[left]["dt"]
            best_events = events[left:right + 1]
    return best_count, best_start, best_events


def main():
    rows = load_logs(DATA_FILE)
    total = len(rows)
    successes = [r for r in rows if r["status"] == "success"]
    failures = [r for r in rows if r["status"] == "failed"]
    success_rate = 100 * len(successes) / total
    failure_rate = 100 * len(failures) / total
    mfa_rate = 100 * sum(1 for r in successes if r["mfa_used"] == "yes") / len(successes)
    unique_users = sorted({r["username"] for r in rows})
    unique_ips = sorted({r["source_ip"] for r in rows})
    date_from, date_to = rows[0]["dt"].date(), rows[-1]["dt"].date()

    failures_by_hour = Counter(r["dt"].hour for r in failures)
    top_ips = Counter(r["source_ip"] for r in failures).most_common(5)
    top_users_failed = Counter(r["username"] for r in failures).most_common(5)

    # --- Rule 1: failed-login burst per (username, source IP) ---
    by_user_ip = defaultdict(list)
    for r in failures:
        by_user_ip[(r["username"], r["source_ip"])].append(r)
    bursts = []
    for (user, ip), events in by_user_ip.items():
        count, start, _ = max_in_window(events, BURST_WINDOW_MIN)
        if count >= BURST_MIN_FAILURES:
            bursts.append({"username": user, "ip": ip, "count": count,
                           "window_start": start, "total_failures": len(events)})
    bursts.sort(key=lambda b: -b["count"])

    # --- Rule 2: busy source IP (brute-force-like vs spraying-like) ---
    by_ip = defaultdict(list)
    for r in failures:
        by_ip[r["source_ip"]].append(r)
    busy_ips = []
    for ip, events in by_ip.items():
        count, start, window_events = max_in_window(events, IP_WINDOW_MIN)
        if count >= IP_MIN_FAILURES:
            usernames = sorted({e["username"] for e in window_events})
            kind = ("password-spraying-like" if len(usernames) >= SPRAY_MIN_USERNAMES
                    else "brute-force-like")
            busy_ips.append({"ip": ip, "count": count, "window_start": start,
                             "usernames": usernames, "kind": kind,
                             "total_failures": len(events)})
    busy_ips.sort(key=lambda b: -b["count"])

    # --- Rule 3: unusual-hour successful logins (02:00-04:59) ---
    unusual = [r for r in successes if r["dt"].hour in UNUSUAL_HOURS]
    unusual_by_user = Counter(r["username"] for r in unusual).most_common()

    # --- Rule 4: success shortly after many failures (review first) ---
    failures_by_user = defaultdict(list)
    for r in failures:
        failures_by_user[r["username"]].append(r)
    success_after = []
    for s in successes:
        lookback = timedelta(minutes=SUCCESS_LOOKBACK_MIN)
        prior = [f for f in failures_by_user[s["username"]]
                 if s["dt"] - lookback <= f["dt"] < s["dt"]]
        if len(prior) >= SUCCESS_AFTER_FAILURES:
            success_after.append({"username": s["username"], "ip": s["source_ip"],
                                  "time": s["dt"], "prior_failures": len(prior),
                                  "mfa_used": s["mfa_used"]})

    # --- Rule 5: impossible-travel-like (known country change < 60 min) ---
    # "Unknown" country is skipped: we cannot judge travel without a location.
    successes_by_user = defaultdict(list)
    for r in successes:
        successes_by_user[r["username"]].append(r)
    travel = []
    for user, events in successes_by_user.items():
        for prev, cur in zip(events, events[1:]):
            gap_min = (cur["dt"] - prev["dt"]).total_seconds() / 60
            if (prev["country"] != cur["country"]
                    and "Unknown" not in (prev["country"], cur["country"])
                    and gap_min <= TRAVEL_WINDOW_MIN):
                travel.append({"username": user, "from_country": prev["country"],
                               "to_country": cur["country"], "from_time": prev["dt"],
                               "to_time": cur["dt"], "gap_min": round(gap_min)})

    flagged_total = (len(bursts) + len(busy_ips) + len(unusual)
                     + len(success_after) + len(travel))

    # ---------------- Print summary ----------------
    print("=" * 64)
    print("SECURITY LOG ANALYSIS  (synthetic data, defensive/educational)")
    print("=" * 64)
    print(f"Period: {date_from} to {date_to}")
    print(f"Total login attempts : {total}")
    print(f"Successful           : {len(successes)} ({success_rate:.1f}%)")
    print(f"Failed               : {len(failures)} ({failure_rate:.1f}%)")
    print(f"Unique users / IPs   : {len(unique_users)} / {len(unique_ips)}")
    print(f"MFA used on successes: {mfa_rate:.1f}%")
    print("\nTop source IPs by failed logins:")
    for ip, n in top_ips:
        print(f"  {ip:<18} {n} failures")
    print("\nFailures by hour (00-23):")
    print("  " + ", ".join(f"{h:02d}:{failures_by_hour.get(h, 0)}" for h in range(24)))
    print(f"\nFlagged: {len(bursts)} burst(s), {len(busy_ips)} busy IP(s), "
          f"{len(unusual)} unusual-hour success(es), "
          f"{len(success_after)} success-after-failures, "
          f"{len(travel)} impossible-travel-like")
    for b in bursts:
        print(f"  BURST  {b['username']} from {b['ip']}: {b['count']} failures "
              f"in {BURST_WINDOW_MIN} min from {b['window_start']}")
    for b in busy_ips:
        print(f"  BUSY IP {b['ip']} ({b['kind']}): {b['count']} failures in "
              f"{IP_WINDOW_MIN} min, {len(b['usernames'])} username(s), "
              f"from {b['window_start']}")
    for s in success_after:
        print(f"  REVIEW {s['username']} succeeded at {s['time']} from {s['ip']} "
              f"after {s['prior_failures']} failures in the previous hour "
              f"(MFA: {s['mfa_used']})")
    for t in travel:
        print(f"  TRAVEL {t['username']}: {t['from_country']} -> {t['to_country']} "
              f"in {t['gap_min']} min ({t['to_time']})")
    print(f"\nWrote {INSIGHTS_FILE}")

    # ---------------- Write insights.md ----------------
    lines = []
    lines.append("# Security Log Analysis — Insights")
    lines.append("")
    lines.append("> **Synthetic data, defensive/educational use only.** All usernames,")
    lines.append("> timestamps and IP addresses were invented for learning (IPs use the")
    lines.append("> RFC 5737 documentation ranges). Nothing here is a real login record.")
    lines.append("")
    lines.append(f"- **Period:** {date_from} to {date_to}")
    lines.append(f"- **Total login attempts:** {total}")
    lines.append(f"- **Successful:** {len(successes)} ({success_rate:.1f}%)")
    lines.append(f"- **Failed:** {len(failures)} ({failure_rate:.1f}%)")
    lines.append(f"- **Unique users:** {len(unique_users)} · **Unique source IPs:** {len(unique_ips)}")
    lines.append(f"- **MFA used on successful logins:** {mfa_rate:.1f}%")
    lines.append(f"- **Flagged items:** {flagged_total} "
                 f"({len(bursts)} burst, {len(busy_ips)} busy IPs, {len(unusual)} unusual-hour, "
                 f"{len(success_after)} success-after-failures, {len(travel)} impossible-travel-like)")
    lines.append("")
    lines.append("## Top source IPs by failed logins")
    lines.append("")
    lines.append("| Source IP | Failed logins |")
    lines.append("|---|---:|")
    for ip, n in top_ips:
        lines.append(f"| {ip} | {n} |")
    lines.append("")
    lines.append("## Top usernames by failed logins")
    lines.append("")
    lines.append("| Username | Failed logins |")
    lines.append("|---|---:|")
    for user, n in top_users_failed:
        lines.append(f"| {user} | {n} |")
    lines.append("")
    lines.append("## Failed logins by hour of day")
    lines.append("")
    lines.append("| Hour | " + " | ".join(f"{h:02d}" for h in range(24)) + " |")
    lines.append("|---|" + "---:|" * 24)
    lines.append("| Failures | " + " | ".join(str(failures_by_hour.get(h, 0)) for h in range(24)) + " |")
    lines.append("")
    lines.append(f"## Rule 1 — Failed-login bursts (≥{BURST_MIN_FAILURES} failures per user+IP in {BURST_WINDOW_MIN} min)")
    lines.append("")
    if bursts:
        lines.append("| Username | Source IP | Failures in window | Window start | Total failures (user+IP) |")
        lines.append("|---|---|---:|---|---:|")
        for b in bursts:
            lines.append(f"| {b['username']} | {b['ip']} | {b['count']} | {b['window_start']} | {b['total_failures']} |")
    else:
        lines.append("None flagged.")
    lines.append("")
    lines.append(f"## Rule 2 — Busy source IPs (≥{IP_MIN_FAILURES} failures from one IP in {IP_WINDOW_MIN} min)")
    lines.append("")
    lines.append("Many usernames from one IP looks like password spraying; one username")
    lines.append("looks like a brute-force attempt against a single account.")
    lines.append("")
    if busy_ips:
        lines.append("| Source IP | Pattern | Failures in window | Usernames tried | Window start |")
        lines.append("|---|---|---:|---:|---|")
        for b in busy_ips:
            lines.append(f"| {b['ip']} | {b['kind']} | {b['count']} | {len(b['usernames'])} | {b['window_start']} |")
    else:
        lines.append("None flagged.")
    lines.append("")
    lines.append("## Rule 3 — Unusual-hour successful logins (02:00–04:59)")
    lines.append("")
    lines.append(f"**{len(unusual)}** successful logins happened between 02:00 and 04:59.")
    lines.append("")
    if unusual_by_user:
        lines.append("| Username | Unusual-hour successes |")
        lines.append("|---|---:|")
        for user, n in unusual_by_user:
            lines.append(f"| {user} | {n} |")
        lines.append("")
        lines.append("| Timestamp | Username | Source IP | Country | MFA |")
        lines.append("|---|---|---|---|---|")
        for r in unusual:
            lines.append(f"| {r['timestamp']} | {r['username']} | {r['source_ip']} | {r['country']} | {r['mfa_used']} |")
    lines.append("")
    lines.append(f"## Rule 4 — Success after many failures (≥{SUCCESS_AFTER_FAILURES} failures in previous {SUCCESS_LOOKBACK_MIN} min)")
    lines.append("")
    lines.append("This is the highest-priority flag: it can mean a password was guessed.")
    lines.append("In a real team you would verify with the user and force a password reset.")
    lines.append("")
    if success_after:
        lines.append("| Username | Success time | Source IP | Failures in previous hour | MFA used |")
        lines.append("|---|---|---|---:|---|")
        for s in success_after:
            lines.append(f"| {s['username']} | {s['time']} | {s['ip']} | {s['prior_failures']} | {s['mfa_used']} |")
    else:
        lines.append("None flagged.")
    lines.append("")
    lines.append(f"## Rule 5 — Impossible-travel-like logins (country change within {TRAVEL_WINDOW_MIN} min)")
    lines.append("")
    if travel:
        lines.append("| Username | From | To | Gap | Second login |")
        lines.append("|---|---|---|---:|---|")
        for t in travel:
            lines.append(f"| {t['username']} | {t['from_country']} | {t['to_country']} | {t['gap_min']} min | {t['to_time']} |")
    else:
        lines.append("None flagged.")
    lines.append("")
    lines.append("## What I would do next (defensive response)")
    lines.append("")
    lines.append("1. Verify the success-after-failures account with the user; reset its password and require MFA.")
    lines.append("2. Block or rate-limit the flagged source IPs and alert on repeated failures.")
    lines.append("3. Check whether unusual-hour logins match the users' real working patterns.")
    lines.append("4. Review impossible-travel accounts for shared or stolen credentials.")
    lines.append("")
    INSIGHTS_FILE.write_text("\n".join(lines), encoding="utf-8")


if __name__ == "__main__":
    main()
