# Running the pipeline on GitLab CI

The repository ships two equivalent pipelines:

| File | Platform | Status |
|---|---|---|
| `.github/workflows/security.yml` | GitHub Actions | exercised in this repo |
| `.gitlab-ci.yml` | GitLab CI | portable equivalent, validate once on your runner |

Both run the same six gates with the same thresholds and produce the same
evidence. Choose the one your course infrastructure provides; do not run both
in the report as if they were separate controls.

## 0. Branch model

- `main` — the vulnerable baseline plus the pipeline file. Pushed first; its
  pipeline is red on purpose.
- `fix/security-hardening` — the hardened version, pushed by the second team
  member and merged into `main` through a merge request.

The tags `v0-vulnerable` and `v1-fixed` predate the pipeline file, so they are
code snapshots only. Use the branches for pipeline evidence.

## 1. Concept mapping

| GitHub Actions | GitLab CI |
|---|---|
| `jobs:` | jobs grouped into `stages:` |
| `needs: [image]` | stage order (no `needs` edge, so DAST also runs when the image gate is red) |
| `runs-on: ubuntu-latest` | runner selected by tags / `image:` |
| `actions/checkout@v4` + `fetch-depth: 0` | automatic clone + `GIT_DEPTH: "0"` |
| `actions/upload-artifact@v4` | `artifacts:paths` + `when: always` |
| `if: always()` cleanup | `after_script:` |
| `permissions: contents: read` | job token scopes / protected variables |
| branch protection "required checks" | Settings → Merge requests → *Pipelines must succeed* |

Three details differ on purpose:

- The image job is called `image_scan`, because `image` is a reserved global
  keyword in GitLab CI and cannot be a job name.
- `workflow:rules` runs merge requests, branch pushes and tag pipelines. In the
  delivered repository the red run is on the vulnerable `main` and the green
  run is on the `fix/security-hardening` merge request.
- The `dast` job has no `needs:` edge. Stage order still puts it after the
  image stage, but without `needs` it also runs when the image gate fails, so
  the vulnerable baseline shows a failing DAST job instead of a skipped one.

## 2. Runner requirements

The DAST and image jobs need a Docker daemon:

- **Docker executor with dind** (GitLab.com shared runners, most university
  runners): the file uses `docker:27-dind` as a service and talks to it over
  `DOCKER_HOST=tcp://docker:2375`.
- **Shell executor with Docker installed**: works too, but you can simplify
  the `dast` job by removing `docker cp` and mounting
  `$CI_PROJECT_DIR/tests/dast` directly.

Three dind gotchas are already handled in the file:

1. **Bind mounts resolve inside the dind container**, not in the job
   container. That is why the ZAP config is copied with `docker cp` instead of
   `-v "$PWD/tests/dast:/zap/wrk"`.
2. **The app is published on the dind container**, so the scripted checks use
   `BASE_URL=http://docker:8000` (the service alias), while ZAP runs with
   `--network host` inside dind and keeps `localhost:8000`.
3. **The ZAP image entrypoint is `zap.sh`**, so the keep-alive container is
   started with `--entrypoint tail`. Without it, `tail -f /dev/null` would be
   passed to `zap.sh` and the container would exit immediately.

The DAST job also fails explicitly when the app never becomes healthy; a
health-check loop that silently gives up would turn the gate green on a broken
deployment.

## 3. Variables and secrets

- The pipeline needs **no repository secret** to run. The database password and
  session key for the DAST job are generated from `.env.example` with test
  values, and they never leave the job.
- If you later add a real secret (registry token, deployment key), store it in
  **Settings → CI/CD → Variables**, marked *Masked* and *Protected*. Never put
  it in `.gitlab-ci.yml`.
- `GIT_DEPTH: "0"` is mandatory: with the default shallow clone, Gitleaks
  cannot see the historical secret and the "before" evidence is invalid.

## 4. Making the gates actually block

A pipeline that runs but does not block is theatre. Configure:

1. **Settings → Merge requests → Merge checks**: enable *Pipelines must
   succeed* and *All discussions must be resolved*.
2. **Settings → Repository → Protected branches**: protect `main`, allow merges
   only through merge requests.
3. **Settings → Merge requests → Approvals**: require at least one approval
   from someone other than the author.
4. Do **not** mark a security job `allow_failure: true`. There is none in the
   file, on purpose.

## 5. Evidence to keep

The jobs produce the same artefacts as the GitHub workflow:

- `tests/dast/zap-report.html` and `.json` (uploaded even when the job fails)
- the job log for each gate (red on `main`, green on `fix/security-hardening`)
- `docs/evidence/pipeline-*-red.txt` for the recorded local runs

Take a screenshot of the **failed pipeline** on the vulnerable `main` and the
**green pipeline** on the `fix/security-hardening` merge request. That is the
§4.3 evidence the brief asks for.

## 6. GitLab's built-in scanners

GitLab also offers SAST, Secret Detection, Dependency Scanning, Container
Scanning and DAST as ready-made templates. They are a valid alternative, but
this project uses explicit tools because:

- the thresholds and the exception process are visible in one file;
- the custom Semgrep rules and the Gitleaks rule are part of the deliverable;
- the scripted authorization checks (`idor_check.py`) cover IDOR and missing
  role checks, which neither ZAP nor the built-in DAST finds reliably.

If you switch to the built-in scanners, keep the custom rules and the scripted
checks, and document the threshold mapping explicitly.
