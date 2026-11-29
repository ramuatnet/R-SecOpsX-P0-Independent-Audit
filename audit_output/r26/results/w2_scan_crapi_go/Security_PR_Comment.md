<!-- rsecopsx-scan-comment -->
## R-SecOpsX scan summary

**Target:** `D:\data\Code test\prodtest\crAPI` · **Tool:** R-SecOpsX SAST v2.1 · **Findings:** 300

| Severity | Count |
| --- | --- |
| 🟠 High | 3 |
| 🟡 Medium | 216 |
| 🟢 Low | 81 |

### Top findings

| Rule | Severity | Location | Description |
| --- | --- | --- | --- |
| GENERIC_API_KEY_PASSWORD | 🟡 Medium | deploy/k8s/base/chatbot/config.yaml:14 | Possible hardcoded credential or API key. |
| GENERIC_API_KEY_PASSWORD | 🟡 Medium | deploy/k8s/base/chatbot/config.yaml:20 | Possible hardcoded credential or API key. |
| GENERIC_API_KEY_PASSWORD | 🟡 Medium | deploy/k8s/base/chatbot/config.yaml:54 | Possible hardcoded credential or API key. |
| FLASK_DEBUG | 🟢 Low | services/chatbot/src/chatbot/app.py:39 | Flask debug=True exposes interactive debugger in production. |
| PY_TLS_CERT_VALIDATION_DISABLED | 🟢 Low | services/chatbot/src/mcpserver/auth/middleware.py:74 | Enterprise static control matched: Python TLS Certificate Validation Disabled. |
| PY_TLS_CERT_VALIDATION_DISABLED | 🟢 Low | services/chatbot/src/mcpserver/auth/middleware.py:107 | Enterprise static control matched: Python TLS Certificate Validation Disabled. |
| PY_TLS_CERT_VALIDATION_DISABLED | 🟢 Low | services/chatbot/src/mcpserver/server.py:48 | Enterprise static control matched: Python TLS Certificate Validation Disabled. |
| PY_TLS_CERT_VALIDATION_DISABLED | 🟢 Low | services/chatbot/src/mcpserver/server.py:91 | Enterprise static control matched: Python TLS Certificate Validation Disabled. |
| PY_TLS_CERT_VALIDATION_DISABLED | 🟢 Low | services/chatbot/src/mcpserver/server.py:113 | Enterprise static control matched: Python TLS Certificate Validation Disabled. |
| PY_TLS_CERT_VALIDATION_DISABLED | 🟢 Low | services/chatbot/src/mcpserver/server.py:153 | Enterprise static control matched: Python TLS Certificate Validation Disabled. |
| GO_TLS_INSECURE_SKIP_VERIFY | 🟢 Low | services/community/api/auth/token.go:56 | Enterprise static control matched: Go TLS InsecureSkipVerify true. |
| GO_UNBOUNDED_READALL | 🟢 Low | services/community/api/controllers/coupon_controller.go:33 | Enterprise static control matched: Go Unbounded io.ReadAll / ioutil.ReadAll. |
| GO_UNBOUNDED_READALL | 🟢 Low | services/community/api/controllers/coupon_controller.go:77 | Enterprise static control matched: Go Unbounded io.ReadAll / ioutil.ReadAll. |
| GO_UNBOUNDED_READALL | 🟢 Low | services/community/api/controllers/post_controller.go:36 | Enterprise static control matched: Go Unbounded io.ReadAll / ioutil.ReadAll. |
| GO_UNBOUNDED_READALL | 🟢 Low | services/community/api/controllers/post_controller.go:160 | Enterprise static control matched: Go Unbounded io.ReadAll / ioutil.ReadAll. |
| MISSING_RATE_LIMIT_ENDPOINT | 🟡 Medium | services/community/api/router/routes.go:58 | Enterprise static control matched: Abuse-Prone Endpoint Missing Rate-Limit Control. |
| MISSING_RATE_LIMIT_ENDPOINT | 🟡 Medium | services/community/api/router/routes.go:60 | Enterprise static control matched: Abuse-Prone Endpoint Missing Rate-Limit Control. |
| GO_TLS_INSECURE_SKIP_VERIFY | 🟢 Low | services/community/api/server.go:47 | Enterprise static control matched: Go TLS InsecureSkipVerify true. |
| MISSING_RATE_LIMIT_ENDPOINT | 🟡 Medium | services/gateway-service/main.go:139 | Enterprise static control matched: Abuse-Prone Endpoint Missing Rate-Limit Control. |
| MISSING_RATE_LIMIT_ENDPOINT | 🟡 Medium | services/gateway-service/main.go:140 | Enterprise static control matched: Abuse-Prone Endpoint Missing Rate-Limit Control. |

_…and 280 more finding(s) not shown here (report order) — see the artifacts below._
### Fix snippets (templates — never applied)

**GENERIC_API_KEY_PASSWORD** @ services/web/src/constants/APIConstant.ts:41 — `externalize_credential` (javascript) · **template, human review required**

Before:

```
const API_KEY = "hard-coded credential";
```

After:

```
const API_KEY = process.env.API_KEY;
```

**GENERIC_API_KEY_PASSWORD** @ services/web/src/constants/APIConstant.ts:42 — `externalize_credential` (javascript) · **template, human review required**

Before:

```
const API_KEY = "hard-coded credential";
```

After:

```
const API_KEY = process.env.API_KEY;
```

**GENERIC_API_KEY_PASSWORD** @ services/web/src/constants/actionTypes.ts:21 — `externalize_credential` (javascript) · **template, human review required**

Before:

```
const API_KEY = "hard-coded credential";
```

After:

```
const API_KEY = process.env.API_KEY;
```

**GENERIC_API_KEY_PASSWORD** @ services/web/src/constants/actionTypes.ts:28 — `externalize_credential` (javascript) · **template, human review required**

Before:

```
const API_KEY = "hard-coded credential";
```

After:

```
const API_KEY = process.env.API_KEY;
```

**PY_IDOR_OBJECT_FETCH** @ services/workshop/crapi/mechanic/views.py:235 — `server_side_authorization` (generic) · **template, human review required**

Before:

```
order = db.get_order(order_id)  # id taken from the request
```

After:

```
order = db.get_order(order_id)
if order.owner_id != current_user.id: abort(403)
```

_…and 9 more snippet(s) in the artifacts._

### Artifacts

`clean_report.json`, `Security_Report.sarif`, `Security_Findings_Webhook.json`, `Security_Jira_Import.csv`, `Security_DefectDojo_Import.json`

---
*Generated by R-SecOpsX from the PEM-redacted canonical report. Fix snippets are templates — never applied; human review required.*