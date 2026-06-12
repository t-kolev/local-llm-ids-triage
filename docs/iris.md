# Running the pipeline with DFIR-IRIS

This guide is for readers who want the full pipeline including case creation.
Evaluation-only reproduction (README Steps 1–10) does not need any of this.

## What DFIR-IRIS is and why it is in the pipeline

DFIR-IRIS is an open-source incident-response case-management platform with a
REST API. In the pipeline it is the escalation target: when the policy gate
authorises a case, the triage verdict is expanded into a full case bundle —
title, summary, notes, assets, IOCs, tasks, and evidence records — and pushed
to IRIS.

## Starting IRIS with Docker Compose

Prerequisites: Docker Desktop installed and running
(https://docs.docker.com/desktop/mac/install/ — on Linux, Docker Engine with
the compose plugin).

IRIS is not bundled with this repository; it runs from the official
`dfir-iris/iris-web` Docker Compose project:

```bash
git clone https://github.com/dfir-iris/iris-web.git
cd iris-web
cp .env.model .env          # IRIS's own env template (not this repo's .env)
docker compose pull
docker compose up -d
```

Wait roughly 60 seconds for the containers to become healthy.

Verification: `curl -k https://localhost:443` returns an HTML response.

If this fails: check Docker Desktop is actually running (`docker ps`), and
check that port 443 is not already in use (`sudo lsof -i :443`).

## First-time IRIS configuration

1. Open `https://localhost:443` in a browser and accept the self-signed
   certificate warning (expected for the local instance).
2. Log in with the default administrator credentials. These are documented by
   the IRIS project itself (printed in the `docker compose` logs on first
   start, or set via `IRIS_ADM_PASSWORD` in IRIS's `.env`) — they are not
   reproduced here.
3. Create a customer record (Advanced → Customers). Note its numeric ID —
   the triage scripts take it as the `--customer-id` CLI argument (a fresh
   instance's first customer is usually ID 1).
4. Retrieve your API key from the user profile menu (My settings → API key).
5. In **this repository's** `.env`, set:

```
IRIS_URL=https://localhost:443
IRIS_API_KEY=<the key from step 4>
IRIS_VERIFY_TLS=false
```

(The customer is passed per command with `--customer-id`, not via `.env`. The
optional `IRIS_EVIDENCE_TYPE_ID`, `IRIS_EVENT_CATEGORY_ID`, and
`IRIS_TASK_ASSIGNEE_IDS` variables in `.env.example` can stay blank unless
your instance uses non-default object types.)

## Running triage with case creation

Take any triage command from the root README and remove `--no-case-create`.
Alerts that pass the policy gate will appear as cases in the
IRIS UI under the configured customer; the console prints `CASE CREATED` per
escalated alert.

## Loading a pre-computed triage result into IRIS

To inspect cases in IRIS without re-running the model:

```bash
python src/iris/create_iris_cases_from_triaged_json.py Triaged/local/triage_qwen3_14b.json \
  --customer-id 1
```

Useful flags: `--dry-run` shows what would be created without writing to
IRIS; `--all-triaged` imports every parsed verdict instead of only those that
pass the case heuristic; `--limit N` processes only the first N records.

## TLS note

`IRIS_VERIFY_TLS=false` disables certificate verification to accept the local
instance's self-signed certificate. Do not use this setting against a
production IRIS instance — point `IRIS_URL` at it only with verification
enabled (`IRIS_VERIFY_TLS=true`).
