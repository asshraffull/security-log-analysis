# Security Log Analysis — Insights

> **Synthetic data, defensive/educational use only.** All usernames,
> timestamps and IP addresses were invented for learning (IPs use the
> RFC 5737 documentation ranges). Nothing here is a real login record.

- **Period:** 2026-11-01 to 2026-11-30
- **Total login attempts:** 1055
- **Successful:** 897 (85.0%)
- **Failed:** 158 (15.0%)
- **Unique users:** 18 · **Unique source IPs:** 23
- **MFA used on successful logins:** 84.2%
- **Flagged items:** 23 (1 burst, 2 busy IPs, 14 unusual-hour, 1 success-after-failures, 5 impossible-travel-like)

## Top source IPs by failed logins

| Source IP | Failed logins |
|---|---:|
| 203.0.113.77 | 48 |
| 198.51.100.214 | 36 |
| 192.0.2.17 | 7 |
| 192.0.2.15 | 7 |
| 192.0.2.12 | 6 |

## Top usernames by failed logins

| Username | Failed logins |
|---|---:|
| j.borg | 53 |
| p.zammit | 9 |
| l.farrugia | 9 |
| m.camilleri | 8 |
| k.vella | 8 |

## Failed logins by hour of day

| Hour | 00 | 01 | 02 | 03 | 04 | 05 | 06 | 07 | 08 | 09 | 10 | 11 | 12 | 13 | 14 | 15 | 16 | 17 | 18 | 19 | 20 | 21 | 22 | 23 |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| Failures | 0 | 0 | 0 | 0 | 0 | 0 | 3 | 5 | 7 | 55 | 3 | 7 | 7 | 7 | 41 | 7 | 4 | 0 | 3 | 1 | 3 | 5 | 0 | 0 |

## Rule 1 — Failed-login bursts (≥10 failures per user+IP in 15 min)

| Username | Source IP | Failures in window | Window start | Total failures (user+IP) |
|---|---|---:|---|---:|
| j.borg | 203.0.113.77 | 48 | 2026-11-18 09:12:00 | 48 |

## Rule 2 — Busy source IPs (≥15 failures from one IP in 60 min)

Many usernames from one IP looks like password spraying; one username
looks like a brute-force attempt against a single account.

| Source IP | Pattern | Failures in window | Usernames tried | Window start |
|---|---|---:|---:|---|
| 203.0.113.77 | brute-force-like | 48 | 1 | 2026-11-18 09:12:00 |
| 198.51.100.214 | password-spraying-like | 36 | 18 | 2026-11-22 14:03:00 |

## Rule 3 — Unusual-hour successful logins (02:00–04:59)

**14** successful logins happened between 02:00 and 04:59.

| Username | Unusual-hour successes |
|---|---:|
| m.camilleri | 5 |
| a.anik | 4 |
| s.greca | 3 |
| k.vella | 2 |

| Timestamp | Username | Source IP | Country | MFA |
|---|---|---|---|---|
| 2026-11-05 02:14:00 | m.camilleri | 192.0.2.12 | Malta | yes |
| 2026-11-06 02:22:00 | a.anik | 192.0.2.10 | Malta | yes |
| 2026-11-08 03:44:00 | s.greca | 192.0.2.13 | Malta | yes |
| 2026-11-09 03:02:00 | m.camilleri | 192.0.2.12 | Malta | yes |
| 2026-11-11 02:36:00 | k.vella | 192.0.2.14 | Malta | yes |
| 2026-11-12 03:15:00 | a.anik | 192.0.2.10 | Malta | yes |
| 2026-11-13 02:47:00 | m.camilleri | 192.0.2.12 | Malta | yes |
| 2026-11-16 02:19:00 | s.greca | 192.0.2.13 | Malta | yes |
| 2026-11-19 02:51:00 | a.anik | 192.0.2.10 | Malta | yes |
| 2026-11-20 03:31:00 | m.camilleri | 192.0.2.12 | Malta | yes |
| 2026-11-23 04:12:00 | k.vella | 192.0.2.14 | Malta | yes |
| 2026-11-24 03:27:00 | s.greca | 192.0.2.13 | Malta | yes |
| 2026-11-26 04:05:00 | a.anik | 192.0.2.10 | Malta | yes |
| 2026-11-27 02:08:00 | m.camilleri | 192.0.2.12 | Malta | yes |

## Rule 4 — Success after many failures (≥10 failures in previous 60 min)

This is the highest-priority flag: it can mean a password was guessed.
In a real team you would verify with the user and force a password reset.

| Username | Success time | Source IP | Failures in previous hour | MFA used |
|---|---|---|---:|---|
| j.borg | 2026-11-18 09:28:10 | 203.0.113.77 | 48 | no |

## Rule 5 — Impossible-travel-like logins (country change within 60 min)

| Username | From | To | Gap | Second login |
|---|---|---|---:|---|
| j.borg | Malta | Spain | 40 min | 2026-11-25 09:40:00 |
| m.camilleri | Malta | United Kingdom | 45 min | 2026-11-15 12:05:00 |
| m.camilleri | United Kingdom | Malta | 36 min | 2026-11-15 12:40:36 |
| a.anik | Malta | Germany | 35 min | 2026-11-10 10:35:00 |
| a.anik | Germany | Malta | 44 min | 2026-11-10 11:19:28 |

## What I would do next (defensive response)

1. Verify the success-after-failures account with the user; reset its password and require MFA.
2. Block or rate-limit the flagged source IPs and alert on repeated failures.
3. Check whether unusual-hour logins match the users' real working patterns.
4. Review impossible-travel accounts for shared or stolen credentials.
