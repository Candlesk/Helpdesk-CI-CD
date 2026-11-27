# Evidence folder

Every claim in the report should point to a file here. Use a predictable name:

Captured in this repository:

```
v1-before.txt          v1-after.txt
v2-before.txt          v2-after.txt
v3-before.txt          v3-after.txt
v4-before.txt          v4-after.txt
v5-before.txt          v5-after.txt
v6-after.txt           (before = pipeline-deps-red.txt)
pipeline-secrets-red.txt
pipeline-deps-red.txt
pipeline-iac-red.txt
pipeline-image-after.txt
zap-before.html        zap-before.json
zap-before-policy.txt
zap-after.html         zap-after.json
zap-after-summary.txt
```

Still to capture on the target machine (needs `kind`/`kubectl`):

```
admission-rejected.png
netpol-before.png      netpol-after.png
detection-alert.png
ir-timeline.md
pipeline-green.png
```

Rules:

- Capture the **request and response**, not just the browser.
- Include the timestamp and the environment (local compose / kind).
- Redact real secrets; fake values are fine.
- Do not edit screenshots after capture; annotate in the report instead.
- Keep the raw ZAP JSON as well as the HTML report.
