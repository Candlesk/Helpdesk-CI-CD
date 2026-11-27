# AI usage declaration

The brief (§6) requires the team to declare how AI was used. This file is the
working declaration; copy the final version into the report and keep it
consistent with what actually happened.

## Rules we followed

1. **AI never sees real secrets or personal data.** The repository contains
   only fake data and revoked/placeholder values.
2. **Every AI-produced artefact is reviewed by a human** before it is committed
   or demonstrated. The reviewer must be able to explain it in the oral exam.
3. **AI output is not evidence.** A claim is only accepted when a scan, a test
   or a manual check in `docs/evidence/` backs it.
4. **Offensive actions stay on our own instance.** AI-suggested payloads were
   only run against the local HelpDesk deployment.

## What AI assisted with in this baseline

| Area | AI contribution | Human verification |
|---|---|---|
| Application scaffold | FastAPI routes, templates, schema, seed data | Ran the app, exercised all four roles |
| Intentional flaws | V1–V6 implementation and payloads | Reproduced each flaw manually and with `tests/dast/idor_check.py` |
| Pipeline | GitHub Actions jobs for the five gates + DAST | Ran each tool locally; confirmed exit codes and redacted output |
| Deployment | Dockerfile, manifests, NetworkPolicies, Kyverno policy | `trivy config` clean on `deploy/`; manifests parsed with PyYAML (runtime test on kind pending) |
| DAST | ZAP automation plan and report gate | Ran authenticated ZAP; report inspected and policy applied |
| Documentation | Threat model, register, policy, IR plan, demo script | Reviewed line by line; cross-checked every claim against evidence |

## What the team must add before submission

- Name the model/tool used and the dates.
- State which AI suggestions were **rejected** and why (this is usually the
  most convincing part of the declaration).
- Confirm that each member can explain the components they own without AI.
- Confirm that no real secret or personal data was ever pasted into a prompt.

## Template paragraph for the report

> We used <tool/model> to assist with scaffolding the application, drafting the
> pipeline and deployment manifests, and producing the first draft of the
> documentation. Every artefact was reviewed and executed by a team member
> before being committed. All vulnerabilities were reproduced manually and
> recorded in `docs/evidence/`. We rejected <example> because <reason>. No real
> credentials or personal data were shared with the tool, and all offensive
> testing was performed against our own local deployment.

## Honesty note

If the team cannot explain a component during the defense, remove it or
rewrite it. An unexplained artefact is worse than a missing feature.
