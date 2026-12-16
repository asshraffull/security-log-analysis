# Security Log Analysis

A beginner-friendly, **defensive** security project: analysing login logs to spot
suspicious patterns — the way a security analyst or SOC (Security Operations Centre)
team would. Built with plain Python and vanilla HTML/CSS/JavaScript, no libraries.

> **Synthetic data, defensive/educational use only.** Every username, timestamp and
> IP address in this project was invented for learning. IP addresses use the
> RFC 5737 documentation ranges (`192.0.2.0/24`, `198.51.100.0/24`,
> `203.0.113.0/24`), which are reserved for examples and never appear on the real
> internet. This project teaches how to *detect* attacks; it contains no tooling
> to perform them.

**Author:** MD Ashraful Islam Anik — ICT student in Malta

## What it does

The dataset (`data/login_logs.csv`) contains **1,055 synthetic login attempts**
from **18 users** over **1–30 November 2026**, with mostly normal behaviour plus a
few planted attack-like patterns. The analysis script applies five simple,
explainable detection rules and reports everything it flags.

## Headline findings

| Metric | Result |
|---|---|
| Total login attempts | 1,055 |
| Successful | 897 (85.0%) |
| Failed | 158 (15.0%) |
| Unique users / source IPs | 18 / 23 |
| MFA used on successful logins | 84.2% |
| Flagged items | 23 |

1. **Brute-force-like burst + success (critical).** On 18 Nov, account `j.borg`
   received **48 failed logins in 15 minutes** from `203.0.113.77`, followed by a
   **successful login at 09:28 with no MFA**. A success right after many failures
   is the highest-priority flag — it can mean a password was guessed.
2. **Password-spraying-like pattern.** On 22 Nov, `198.51.100.214` made
   **36 failed attempts across all 18 usernames** (2 tries each) within an hour —
   trying a few common passwords against many accounts to stay under lockout limits.
   All 36 failed.
3. **Two IPs caused most failures.** The two unknown IPs above produced
   **84 of 158 failures (53%)**; every normal user IP had at most 7 failures all month.
4. **Unusual-hour logins.** **14 successful logins** happened between 02:00–04:59,
   from 4 users (`m.camilleri` 5, `a.anik` 4, `s.greca` 3, `k.vella` 2) — all from
   their usual IPs with MFA, so these look like night owls rather than attackers,
   but a real team would still check.
5. **Impossible-travel-like logins.** **5 flags** involving 3 users, e.g. `a.anik`
   logged in from Malta then **Germany 35 minutes later**. One foreign login
   creates two flags: the trip out and the trip back.

Failures by hour show the story clearly: a spike of **55 failures at 09:00**
(the burst) and **41 at 14:00** (the spraying), against a normal background of
0–7 per hour.

## Detection rules (in plain words)

| Rule | Logic | Why it matters |
|---|---|---|
| Failed-login burst | ≥10 failures for one user+IP in 15 min | Someone guessing one account's password |
| Busy source IP | ≥15 failures from one IP in 60 min | ≥8 usernames = spraying-like; 1 username = brute-force-like |
| Unusual hour | Success between 02:00–04:59 | Attackers don't keep office hours |
| Success after failures | Success with ≥10 failures in previous 60 min | Password may have been guessed — review first |
| Impossible travel | Country change within 60 min | Credentials may be shared or stolen |

Thresholds are constants at the top of `analysis/analyze.py` — change them and
re-run to see how sensitivity affects the flags.

## Project structure

```
security-log-analysis/
├── index.html              # Offline dashboard (open in any browser)
├── style.css
├── script.js               # Canvas charts + table filter, no libraries
├── data/
│   └── login_logs.csv      # 1,055 synthetic login attempts
├── analysis/
│   ├── analyze.py          # Detection rules, Python standard library only
│   └── insights.md         # Generated report with every flagged event
└── README.md
```

CSV columns: `timestamp, username, source_ip, country, device_browser, status, mfa_used`

## How to run

```bash
# 1. Run the analysis (prints a summary, regenerates analysis/insights.md)
python3 analysis/analyze.py

# 2. View the dashboard — just open index.html in a browser.
#    It works fully offline; no server or internet needed.
```

## What I learned

- How normal login behaviour looks in data (working-hours peak, ~8% typo failures,
  stable home IPs) — you need a baseline before "suspicious" means anything.
- The difference between brute force (many tries, one account) and password
  spraying (few tries, many accounts), and why each needs a different rule.
- Rolling time windows with a two-pointer scan, using only the Python standard library.
- Why MFA matters: the one critical success in this dataset was also the one
  without MFA.

## Defensive next steps (if this were real)

1. Verify the `j.borg` success with the user, force a password reset, require MFA.
2. Block or rate-limit `203.0.113.77` and `198.51.100.214`; alert on repeat failures.
3. Confirm the unusual-hour users really work at night.
4. Review impossible-travel accounts for shared or stolen credentials.

---

*Synthetic data for defensive learning only — no real accounts, people or systems.*
*MD Ashraful Islam Anik.*
