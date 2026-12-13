---
name: Real-world — SQL injection
description: SQLi as found in real reports — unauthenticated API search params, sortBy, POST fields and headers — with the exact proof patterns triagers accepted and where to stop.
triggers: sql, sqli, searchtext, sortby, order by, waitfor, sleep, mssql, mysql, syntax error, odbc, oracle, swagger
tools: sqlmap
always: false
kind: real-world
classes: sql-injection
related: sqlmap-sql-injection
source: HackerOne report 3778282 (public disclosure); public disclosures DoD 2759243, DoD 313037, DoD 2597543
---

## Case studies
- **Essity WDM #3778282**:
  - Discovery: the in-scope Angular shell leaked `window.baseApiUrl` → a backend on Azure with Swagger at
    `/index.html` and `/swagger/v2/swagger.json` (3 GET paths).
  - Signal: `GET /api/WDMProduct?searchText=`: `'` → 500, `''` → OK, `')` opens the context.
  - Inferred query: `LIKE '%' + @searchText + '%'` inside parentheses.
  - Proof:
    1. baseline `test` → 29 bytes;
    2. `zzz') OR 1=1--` → 22,911 bytes and 179 rows;
    3. `zzz') OR 1=2--` → 29 bytes;
    4. `(SELECT COUNT(*) FROM sys.tables)>0` true → MSSQL;
    5. `zzz');WAITFOR DELAY '0:0:6'--` → 6.43 s vs about 0.2 s → stacked queries.
  - Limited blind extraction: DB name, user, host, version and table names only (about 1000 requests). The
    hunter stopped there.
  - CORS `*` meant cross-origin exploitation was possible. Critical, fixed.
- **DoD #2759243**: `sortBy` on an `.aspx` search: `1 WAITFOR DELAY '0:0:5'--` vs `'0:0:0'`. Medium.
- **DoD #313037**: POST `rememail` (PHP/MySQL): a `sleep(2)` vs `sleep(0)` pair plus an
  `IF(MID(@@version,1,1)=4,…)` true/false timing oracle. High; a shared DB with a sibling host.
- **DoD #2597543**: the `User-Agent` header was boolean-injectable, found with sqlmap at a high level. Proof
  was sqlmap output only; a manual pair would have been stronger.

## How to test
1. Candidates:
   - APIs from JS/Swagger with search, sort or filter parameters;
   - legacy `.aspx`/`.php` endpoints;
   - quote-induced 500s seen in recon results.
2. sqlmap with `params=<that param>`, level 1, risk 1, BEUT, on 1–3 URLs. Header candidates: level 3 on ONE URL.
3. Always add a manual boolean pair and a time pair to manual_checks (closing characters adapted to the
   context).
4. Proof ceiling: DBMS, version, current DB and user, one table name. Never rows.

## Report angle
Discovery vector → baseline/true/false/time table (status, bytes, rows, seconds) → inferred query → minimal
metadata → potential (stacked DML, xp_cmdshell) clearly marked as potential → fix (parameterisation, least
privilege, CORS, remove Swagger).
