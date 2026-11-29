<!-- rsecopsx-scan-comment -->
## R-SecOpsX scan summary

**Target:** `D:\data\Code test\prodtest\wrongsecrets-master` · **Tool:** R-SecOpsX SAST v2.1 · **Findings:** 154

| Severity | Count |
| --- | --- |
| 🔴 Critical | 10 |
| 🟠 High | 22 |
| 🟡 Medium | 51 |
| 🟢 Low | 71 |

### Top findings

| Rule | Severity | Location | Description |
| --- | --- | --- | --- |
| GENERIC_API_KEY_PASSWORD | 🟡 Medium | js/index.js:3 | Possible hardcoded credential or API key. |
| GO_SHARED_MAP_RACE | 🟢 Low | scripts/sort_contibutors/main.go:45 | Enterprise static control matched: Go Shared Map/Slice Race Indicator. |
| GO_SHARED_MAP_RACE | 🟢 Low | scripts/sort_contibutors/main.go:72 | Enterprise static control matched: Go Shared Map/Slice Race Indicator. |
| HARDCODED_CREDENTIAL_COMPARISON | 🟢 Low | scripts/sort_contibutors/main_test.go:27 | A credential-named value is compared against a literal, so the secret is committed to source and doubles as the autho... |
| HARDCODED_CREDENTIAL_COMPARISON | 🟢 Low | scripts/sort_contibutors/main_test.go:35 | A credential-named value is compared against a literal, so the secret is committed to source and doubles as the autho... |
| SPRING_MISSING_VALIDATION | 🟡 Medium | src/main/java/org/owasp/wrongsecrets/challenges/ChallengesController.java:190 | Enterprise static control matched: Spring Missing @Valid / @Validated Indicator. |
| SPRING_MISSING_VALIDATION | 🟡 Medium | src/main/java/org/owasp/wrongsecrets/challenges/ChallengesController.java:204 | Enterprise static control matched: Spring Missing @Valid / @Validated Indicator. |
| MISSING_RATE_LIMIT_ENDPOINT | 🟡 Medium | src/main/java/org/owasp/wrongsecrets/challenges/ChallengesController.java:190 | Enterprise static control matched: Abuse-Prone Endpoint Missing Rate-Limit Control. |
| MISSING_RATE_LIMIT_ENDPOINT | 🟡 Medium | src/main/java/org/owasp/wrongsecrets/challenges/ChallengesController.java:191 | Enterprise static control matched: Abuse-Prone Endpoint Missing Rate-Limit Control. |
| MISSING_RATE_LIMIT_ENDPOINT | 🟡 Medium | src/main/java/org/owasp/wrongsecrets/challenges/ChallengesController.java:192 | Enterprise static control matched: Abuse-Prone Endpoint Missing Rate-Limit Control. |
| MISSING_RATE_LIMIT_ENDPOINT | 🟡 Medium | src/main/java/org/owasp/wrongsecrets/challenges/ChallengesController.java:195 | Enterprise static control matched: Abuse-Prone Endpoint Missing Rate-Limit Control. |
| TAINT_MULTIPART_TRAVERSAL | 🟡 Medium | src/main/java/org/owasp/wrongsecrets/challenges/cloud/Challenge10.java:40 | Source-to-sink indicator: fileName reaches Paths.get near the same function/block. |
| TAINT_MULTIPART_TRAVERSAL | 🟡 Medium | src/main/java/org/owasp/wrongsecrets/challenges/cloud/Challenge9.java:43 | Source-to-sink indicator: FILENAME reaches Paths.get near the same function/block. |
| JAVA_J2_WEAK_CRYPTO | 🟢 Low | src/main/java/org/owasp/wrongsecrets/challenges/docker/Challenge29.java:29 | Java security API semantic finding: Cipher.getInstance("RSA/ECB/. |
| JAVA_CIPHER_CBC_STATIC_IV | 🟢 Low | src/main/java/org/owasp/wrongsecrets/challenges/docker/Challenge35.java:56 | Enterprise static control matched: Java AES/CBC Cipher with Static IV. |
| MD5_USAGE | 🟡 Medium | src/main/java/org/owasp/wrongsecrets/challenges/docker/Challenge41.java:52 | MD5 is cryptographically broken. |
| JAVA_J2_WEAK_HASH | 🟡 Medium | src/main/java/org/owasp/wrongsecrets/challenges/docker/Challenge41.java:52 | Java security API semantic finding: MessageDigest.getInstance("MD5". |
| MD5_USAGE | 🟡 Medium | src/main/java/org/owasp/wrongsecrets/challenges/docker/Challenge49.java:68 | MD5 is cryptographically broken. |
| JAVA_J2_WEAK_HASH | 🟡 Medium | src/main/java/org/owasp/wrongsecrets/challenges/docker/Challenge49.java:68 | Java security API semantic finding: MessageDigest.getInstance("MD5". |
| JAVA_CIPHER_CBC_STATIC_IV | 🟢 Low | src/main/java/org/owasp/wrongsecrets/challenges/docker/Challenge54.java:42 | Enterprise static control matched: Java AES/CBC Cipher with Static IV. |

_…and 134 more finding(s) not shown here (report order) — see the artifacts below._
### Fix snippets (templates — never applied)

**GENERIC_API_KEY_PASSWORD** @ js/index.js:3 — `externalize_credential` (javascript) · **template, human review required**

Before:

```
const API_KEY = "hard-coded credential";
```

After:

```
const API_KEY = process.env.API_KEY;
```

**TAINT_MULTIPART_TRAVERSAL** @ src/main/java/org/owasp/wrongsecrets/challenges/cloud/Challenge10.java:40 — `resolved_path_containment` (java) · **template, human review required**

Before:

```
new File(base + name)
```

After:

```
Path p = Paths.get(base, name).normalize();
if (!p.startsWith(Paths.get(base).normalize())) throw new IllegalArgumentException("path escape");
```

**TAINT_MULTIPART_TRAVERSAL** @ src/main/java/org/owasp/wrongsecrets/challenges/cloud/Challenge9.java:43 — `resolved_path_containment` (java) · **template, human review required**

Before:

```
new File(base + name)
```

After:

```
Path p = Paths.get(base, name).normalize();
if (!p.startsWith(Paths.get(base).normalize())) throw new IllegalArgumentException("path escape");
```

**JAVA_J2_WEAK_CRYPTO** @ src/main/java/org/owasp/wrongsecrets/challenges/docker/Challenge29.java:29 — `kdf_upgrade` (java) · **template, human review required**

Before:

```
MessageDigest.getInstance("MD5").digest(password)
```

After:

```
SecretKeyFactory skf = SecretKeyFactory.getInstance("PBKDF2WithHmacSHA256");
byte[] hash = skf.generateSecret(new PBEKeySpec(password.toCharArray(), salt, 600000, 256)).getEncoded();
```

**JAVA_CIPHER_CBC_STATIC_IV** @ src/main/java/org/owasp/wrongsecrets/challenges/docker/Challenge35.java:56 — `kdf_upgrade` (java) · **template, human review required**

Before:

```
MessageDigest.getInstance("MD5").digest(password)
```

After:

```
SecretKeyFactory skf = SecretKeyFactory.getInstance("PBKDF2WithHmacSHA256");
byte[] hash = skf.generateSecret(new PBEKeySpec(password.toCharArray(), salt, 600000, 256)).getEncoded();
```

_…and 8 more snippet(s) in the artifacts._

### Artifacts

`clean_report.json`, `Security_Report.sarif`, `Security_Findings_Webhook.json`, `Security_Jira_Import.csv`, `Security_DefectDojo_Import.json`

---
*Generated by R-SecOpsX from the PEM-redacted canonical report. Fix snippets are templates — never applied; human review required.*