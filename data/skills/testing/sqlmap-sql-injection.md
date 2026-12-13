---
name: SQLmap — SQL injection
description: Choosing SQLi candidates, configuring sqlmap safely (detection only, risk ≤2), and confirming hits with manual boolean/time controls.
triggers: sql, sqli, injection, mssql, mysql, postgres, oracle, sort, order, filter, searchtext, sqlmap, odbc, syntax error
tools: sqlmap
always: false
kind: tool
classes: sql-injection
related: rw-sql-injection
source: Original (ReconAI); validation patterns from HackerOne report #3778282 and DoD 2759243/#313037/#2597543
---

## Candidates
Rank parameters by evidence:
1. A single quote returns 500 or a DB error, and a doubled quote returns 200. This is the strongest pre-signal
   (WDM: `'` 500, `''` passes, `')` opens).
2. Parameters named or used as `id`, `sortBy`/`order`/`orderBy` (DoD #2759243 was `sortBy`), `filter`,
   `search`/`searchText`, `category`, `lang`, numeric path segments.
3. Old stacks: ASP.NET `.aspx`, classic PHP, ColdFusion; APIs discovered from JS bundles or Swagger.
4. Headers stored by legacy apps (User-Agent, Referer, X-Forwarded-For) need level 3. DoD #2597543 was a
   User-Agent injection.

## Options in this platform
sqlmap runs `--batch`, one thread, with the scan delay; crack, dict and follow are disabled.
- `params`: always set it to the suspect parameter. Testing every parameter multiplies requests and noise.
- `level`: 1 by default. Use 2 only to test cookies; 3 to include User-Agent/Referer, on ONE URL.
- `risk`: 1. Use 2 only when an OR-based boolean is needed. 3 is forbidden: it can modify data.
- `technique`: default `BEUT`. Add `S` (stacked) only when you need to show stacked-query impact on MSSQL or
  Postgres; `T` alone for a pure time-based confirmation; `B` for a fast boolean.
- `smart`: on (only deep-tests parameters with positive heuristics). Turn it off for a parameter you have
  manual evidence for, but that heuristics miss.
- `forms`: only for a page whose form posts to an endpoint not otherwise visible.
- 1–3 URLs, each with real values (`searchText=test`, not empty).

## Reading results
- **Positive**: "Parameter: X (GET) … Type: boolean-based blind / time-based blind / error-based / UNION / stacked
  queries" plus the back-end DBMS. Record the payload sqlmap printed.
- **Weak**: "heuristic … might be injectable", or "all tested parameters do not appear to be injectable" with a
  WAF warning. That is inconclusive, not negative. Say whether a WAF was detected.
- Dynamic pages can fool boolean detection. Always add a manual pair to the manual checks.

## Manual confirmation (put into manual_checks)
- **Boolean pair**:
  - `x') OR 1=1--` vs `x') OR 1=2--`. Compare size and row count.
  - Adapt the closing (`'`, `')`, `"`, none for numeric) to the inferred query.
- **Time pair**:
  - MSSQL `';WAITFOR DELAY '0:0:5'--`; MySQL `'+(select*from(select(sleep(5)))a)+'`; Postgres `';SELECT pg_sleep(5)--`.
  - Always against a 0-second control.
- **DBMS fingerprint without data**:
  - MSSQL `(SELECT COUNT(*) FROM sys.tables)>0`;
  - MySQL `@@version` first character via `IF(...)`.

## Limits of proof
Stop at the DBMS and version, the current DB and user, and optionally one table name. The WDM report extracted
only DB, user, host, version and table names, in about 1000 requests. Never dump rows, users or passwords.
Describe the potential (stacked queries → DML; xp_cmdshell if sysadmin) as potential.
