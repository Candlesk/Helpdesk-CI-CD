# Report outline (6–10 pages)

Use this as the skeleton of the written report. Each section points to the
repository artefact that backs the claim, so every statement is traceable to
code, a pipeline run or an evidence file. If the course requires French,
translate the prose but keep the file names and commands unchanged.

Page budget is a suggestion; the acceptance criteria are content and
traceability, not length.

## 1. Context and scope (~0.5 page)

- Theme chosen (HelpDesk) and why it is a realistic DevSecOps target.
- Team, roles, and the environment used (local Docker Compose + kind).
- Explicit legal scope: only our own instance, fake data, no real secrets.
- Link: `README.md`.

## 2. Architecture and threat model (~1.5 pages)

- Stack diagram and data-flow diagram (`docs/threat-model.md` §2).
- Assets, actors, trust boundaries.
- STRIDE table and OWASP Top 10 mapping (`docs/threat-model.md` §4–5).
- What is out of scope and why.

## 3. Vulnerabilities: before and after (~2 pages)

For each of V1–V6, one short block: cause, impact, reproduction, fix, retest
result. Do not paste full code; point to the file and the evidence.

- Register: `docs/vulnerabilities.md`.
- Evidence: `docs/evidence/v1-before.txt` … `v6-after.txt`.
- ZAP: `docs/evidence/zap-before.json`, `zap-after.json`.

Include the honest "known gaps" subsection (CSRF, rate limiting, TLS locally,
no MFA, process-local logs). A report that claims perfection is weaker than one
that states its limits.

## 4. Security pipeline and blocking policy (~1.5 pages)

- The five gates + authenticated DAST, and where each runs
  (`.github/workflows/security.yml`).
- Severity thresholds and the exception process
  (`docs/blocking-policy.md`).
- Proof of a red pipeline on `v0-vulnerable`: `pipeline-secrets-red.txt`,
  `pipeline-deps-red.txt`, `pipeline-iac-red.txt`, `zap-before-policy.txt`.
- Proof of a green pipeline on `v1-fixed`.
- What the pipeline does **not** prove (blind spots, business logic).

## 5. Deployment hardening (~1.5 pages)

- Image: multi-stage, non-root, read-only rootfs, dropped capabilities,
  seccomp, resource limits (`Dockerfile`, `deploy/manifests/`).
- Kubernetes: namespace with Pod Security `restricted`, ServiceAccount without
  token automount, probes, resource requests/limits.
- Network: default-deny plus targeted allows (`deploy/network/`).
- Admission control: Kyverno policy in `Enforce` mode, negative test with
  `tests/k8s/bad-pod.yaml`.
- Secrets: created with `scripts/create_k8s_secret.sh`, never committed.
- Evidence: `admission-rejected.png`, `netpol-before/after.png` (to capture).

## 6. Secrets management: revoke first, purge after (~1 page)

- The exposed key (V5), why rotation comes before history rewriting.
- Exact sequence and verification (`docs/secrets-rotation.md`).
- Timeline table (T0–T5) with evidence.
- Note: the `v0-vulnerable` tag is retained for the defense, so the full-history
  scan on this repository still reports the historical secret until the purge
  step is executed on the delivered mirror. Say this explicitly rather than
  hiding it.

## 7. Observability and incident response (~1.5 pages)

- Structured logs, correlation id, metrics (`app/middleware.py`,
  `app/metrics.py`, `app/detection.py`).
- The detection demonstrated: SQLi payload → `security.suspicious_request` →
  counter → alert.
- IR plan: detect / contain / eradicate / recover / learn
  (`docs/incident-response.md`), with the SQLi runbook walked through.
- Evidence: `detection-alert.png`, `ir-timeline.md` (to capture).

## 8. AI usage declaration (~0.3 page)

- What AI produced, what the team verified, what was rejected or rewritten.
- See `docs/ai-usage.md`; fill in the team-specific parts honestly.

## 9. Conclusion and limitations (~0.5 page)

- What was delivered against each acceptance criterion.
- Residual risks and the next three improvements you would make.
- What you would do differently on a real project.

## Appendix

- Demo script: `docs/demo-script.md`.
- Full evidence index: `docs/evidence/README.md`.
- Individual contribution sheets: `docs/contribution-sheet.md`.

## Traceability matrix (put this in the report)

| Requirement (brief) | Where it is satisfied | Evidence |
|---|---|---|
| App + DB + auth + sensitive data | `app/`, `db/schema.sql` | running app, `v1-before.txt` |
| ≥ 4 distinct vulnerabilities | V1–V6 | `docs/vulnerabilities.md` |
| Blocking CI with 5 controls | `.github/workflows/security.yml` | `pipeline-*-red.txt` |
| Secrets detection + redaction | Gitleaks job | `pipeline-secrets-red.txt` |
| No secret in repo/history | rotation + purge procedure | `docs/secrets-rotation.md` |
| K8s least privilege + netpol + admission | `deploy/` | `admission-rejected.png` |
| Authenticated DAST before/after | `tests/dast/` | `zap-before/after.json` |
| Logs/metrics + attack detection | `app/` | `detection-alert.png` |
| IR plan detect→learn | `docs/incident-response.md` | `ir-timeline.md` |
| AI usage declared | `docs/ai-usage.md` | report §8 |
