<!-- rsecopsx-scan-comment -->
## R-SecOpsX scan summary

**Target:** `D:\data\Code test\prodtest\Damn-Vulnerable-RESTaurant-API-Game-main` · **Tool:** R-SecOpsX SAST v2.1 · **Findings:** 44

| Severity | Count |
| --- | --- |
| 🟠 High | 1 |
| 🟡 Medium | 42 |
| 🟢 Low | 1 |

### Top findings

| Rule | Severity | Location | Description |
| --- | --- | --- | --- |
| MISSING_RATE_LIMIT_ENDPOINT | 🟡 Medium | app/apis/admin/services/reset_chef_password_service.py:20 | Enterprise static control matched: Abuse-Prone Endpoint Missing Rate-Limit Control. |
| MISSING_RATE_LIMIT_ENDPOINT | 🟡 Medium | app/apis/auth/services/patch_profile_service.py:47 | Enterprise static control matched: Abuse-Prone Endpoint Missing Rate-Limit Control. |
| MISSING_RATE_LIMIT_ENDPOINT | 🟡 Medium | app/apis/auth/services/reset_password_new_password_service.py:30 | Enterprise static control matched: Abuse-Prone Endpoint Missing Rate-Limit Control. |
| MISSING_RATE_LIMIT_ENDPOINT | 🟡 Medium | app/apis/auth/services/reset_password_new_password_service.py:36 | Enterprise static control matched: Abuse-Prone Endpoint Missing Rate-Limit Control. |
| MISSING_RATE_LIMIT_ENDPOINT | 🟡 Medium | app/apis/auth/services/update_profile_service.py:35 | Enterprise static control matched: Abuse-Prone Endpoint Missing Rate-Limit Control. |
| MISSING_RATE_LIMIT_ENDPOINT | 🟡 Medium | app/apis/orders/services/create_order_service.py:5 | Enterprise static control matched: Abuse-Prone Endpoint Missing Rate-Limit Control. |
| MISSING_RATE_LIMIT_ENDPOINT | 🟡 Medium | app/apis/orders/services/create_order_service.py:23 | Enterprise static control matched: Abuse-Prone Endpoint Missing Rate-Limit Control. |
| MISSING_RATE_LIMIT_ENDPOINT | 🟡 Medium | app/apis/orders/services/create_order_service.py:25 | Enterprise static control matched: Abuse-Prone Endpoint Missing Rate-Limit Control. |
| MISSING_RATE_LIMIT_ENDPOINT | 🟡 Medium | app/apis/orders/services/create_order_service.py:26 | Enterprise static control matched: Abuse-Prone Endpoint Missing Rate-Limit Control. |
| MISSING_RATE_LIMIT_ENDPOINT | 🟡 Medium | app/apis/orders/services/create_order_service.py:27 | Enterprise static control matched: Abuse-Prone Endpoint Missing Rate-Limit Control. |
| MISSING_RATE_LIMIT_ENDPOINT | 🟡 Medium | app/apis/orders/services/create_order_service.py:28 | Enterprise static control matched: Abuse-Prone Endpoint Missing Rate-Limit Control. |
| MISSING_RATE_LIMIT_ENDPOINT | 🟡 Medium | app/apis/orders/services/create_order_service.py:32 | Enterprise static control matched: Abuse-Prone Endpoint Missing Rate-Limit Control. |
| TAINT_SQL_INJECTION | 🟡 Medium | app/apis/orders/services/get_order_status.py:41 | Taint flow: route parameter order_id -> order_id -> delivery_data -> status_value -> raw_sql -> db.execute |
| MISSING_RATE_LIMIT_ENDPOINT | 🟡 Medium | app/apis/referrals/service.py:5 | Enterprise static control matched: Abuse-Prone Endpoint Missing Rate-Limit Control. |
| MISSING_RATE_LIMIT_ENDPOINT | 🟡 Medium | app/apis/referrals/service.py:7 | Enterprise static control matched: Abuse-Prone Endpoint Missing Rate-Limit Control. |
| MISSING_RATE_LIMIT_ENDPOINT | 🟡 Medium | app/apis/referrals/service.py:63 | Enterprise static control matched: Abuse-Prone Endpoint Missing Rate-Limit Control. |
| MISSING_RATE_LIMIT_ENDPOINT | 🟡 Medium | app/apis/referrals/service.py:68 | Enterprise static control matched: Abuse-Prone Endpoint Missing Rate-Limit Control. |
| MISSING_RATE_LIMIT_ENDPOINT | 🟡 Medium | app/apis/referrals/service.py:77 | Enterprise static control matched: Abuse-Prone Endpoint Missing Rate-Limit Control. |
| MISSING_RATE_LIMIT_ENDPOINT | 🟡 Medium | app/apis/referrals/service.py:78 | Enterprise static control matched: Abuse-Prone Endpoint Missing Rate-Limit Control. |
| MISSING_RATE_LIMIT_ENDPOINT | 🟡 Medium | app/apis/referrals/service.py:83 | Enterprise static control matched: Abuse-Prone Endpoint Missing Rate-Limit Control. |

_…and 24 more finding(s) not shown here (report order) — see the artifacts below._
### Fix snippets (templates — never applied)

**TAINT_SQL_INJECTION** @ app/apis/orders/services/get_order_status.py:41 — `parameterized_query` (python) · **template, human review required**

Before:

```
cursor.execute("SELECT * FROM users WHERE id=" + str(uid))
```

After:

```
cursor.execute("SELECT * FROM users WHERE id = %s", (uid,))
```

**GENERIC_API_KEY_PASSWORD** @ app/init.py:33 — `externalize_credential` (python) · **template, human review required**

Before:

```
API_KEY = "hard-coded credential"
```

After:

```
API_KEY = os.environ["API_KEY"]
```

**GENERIC_API_KEY_PASSWORD** @ app/init.py:42 — `externalize_credential` (python) · **template, human review required**

Before:

```
API_KEY = "hard-coded credential"
```

After:

```
API_KEY = os.environ["API_KEY"]
```

**GENERIC_API_KEY_PASSWORD** @ app/init.py:51 — `externalize_credential` (python) · **template, human review required**

Before:

```
API_KEY = "hard-coded credential"
```

After:

```
API_KEY = os.environ["API_KEY"]
```

**GENERIC_API_KEY_PASSWORD** @ app/init.py:60 — `externalize_credential` (python) · **template, human review required**

Before:

```
API_KEY = "hard-coded credential"
```

After:

```
API_KEY = os.environ["API_KEY"]
```

_…and 10 more snippet(s) in the artifacts._

### Artifacts

`clean_report.json`, `Security_Report.sarif`, `Security_Findings_Webhook.json`, `Security_Jira_Import.csv`, `Security_DefectDojo_Import.json`

---
*Generated by R-SecOpsX from the PEM-redacted canonical report. Fix snippets are templates — never applied; human review required.*