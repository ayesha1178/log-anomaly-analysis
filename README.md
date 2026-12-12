# System Log Anomaly Analysis

A small Node.js script that reviews sample login logs and lists unusual events.

The log data in `sample_logs.csv` is **made up for this exercise**. IP addresses are from documentation ranges.

## Run
    node analyze.js
Results are printed and saved to `findings.csv`.

## Rules
- 5 failed logins from one IP within 10 minutes: MEDIUM
- Successful login after that: HIGH
- Successful login between 00:00 and 04:59: LOW
- New account created: MEDIUM
- Log cleared: HIGH

## Limitations
- Fixed rules, so slow or multi-IP password guessing is missed.
- Expects simple CSV with no commas inside fields.
- Not real-time.
