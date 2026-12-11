# secbrief — operations (moved from AGENTS.md, 2026-11-14)

Rules live in `AGENTS.md`; this file is procedures only.

## Setup (owner-approved, ~5 min)

```bash
python3 secbrief.py init
$EDITOR config.json    # deb_hosts (ssh key must already work), python_envs, brew_watch
python3 secbrief.py run --baseline   # no alerts on the first run
```

Then schedule (docs/scheduling.md): launchd on macOS, cron on Linux. Default
interval 6h; the reference deployment runs one daily run at 05:00 (see below).
The scheduler must call `secbrief.py run` (no `--baseline`).

## Verification after any change

- `python3 -m unittest tests.test_secbrief` must pass (offline).
- `python3 secbrief.py doctor` shows `last full success`, tracked fingerprints,
  and the alert file age. A fresh briefing mtime older than 2× the interval
  means the scheduler is dead — fix the scheduler, not the state.
- A `点検失敗（degraded）` alert means a source or engine failed and **the
  watermark did not advance**. The alert body lists up to five reasons, one
  flattened line each; the briefing header carries the full list (e.g. ssh host
  down, OSV timeout). Fix the cause and re-run. Do not clear the alert by
  hand; the next full-success run replaces it in the timeline.

## Reading a run

- `briefings/briefing.md` — full report, every run (doctor header on top).
- `alerts/SECBRIEF-ALERT.md` — append-only. New `[要対応]`/`[推奨]`/`[要対応（緩和）]`
  findings and degraded runs land here. Zero new findings = nothing appended
  (silence means "nothing new", not "not run" — `doctor` distinguishes).

## When the owner asks "what does this mean?"

Use `python3 secbrief.py paste` → one file containing `PROMPT.md` (the
explanation contract) + the briefing. Feed it to any LLM. The LLM must follow
PROMPT.md: explain the listed items, prioritize, and **invent nothing**. If the
owner asks to execute a fix, produce the commands and wait for approval
(non-negotiable #1).

## Changing the deployment

- Adding/removing hosts or python envs: edit `config.json`, then run once with
  `--baseline` **only if** the owner approves treating new inventory as clean
  slate; otherwise let the normal diff flow alert on the new packages.
- Upgrading secbrief: `git pull`, run the tests, `doctor`, then one manual run
  and compare coverage numbers with the previous briefing header.
- Do not add new data sources, code execution steps, or outbound calls beyond
  the three feeds without the owner's explicit sign-off (this repo's core
  promise is: three official free feeds, deterministic matching, no surprises).

## Reference deployment

This repository's own installation runs on macOS, scans four Ubuntu hosts over
SSH, and also scans the local Python environments.

- Cadence: one run per day at 05:00 HKT (`StartCalendarInterval` Hour 5 Minute
  0). With a single daily run, a briefing up to ~24h old is on schedule;
  `doctor`'s 2× interval means 48h.
- Interpreter: the launchd job runs the system `/usr/bin/python3` (3.9). A 3.12
  venv is used for manual runs; `python_envs` lists both, so the briefing's
  `pypi=` count covers both package sets. When adding or removing an interpreter,
  update `python_envs` and compare the `pypi=` count before and after.
- Coverage: the briefing header prints `deb_hosts=[...]` and `pypi=N pkgs`. A host
  missing from `deb_hosts` was not collected — its absence is not "clean".
- Alert delivery: secbrief only writes `alerts/SECBRIEF-ALERT.md`. A separate
  watcher forwards new blocks to the operator's chat channel (Matrix/Element in
  the reference deployment; ntfy, email and webhooks also work — see
  `docs/notify.md`). The token, room ID and endpoint stay outside the repository.
- Suppression: an `accepted` entry needs a reason. A KEV finding cannot be
  accepted by design; use `ignore_overrides` only with the owner's written
  reasoning. Never edit `state/state.json` to silence a finding.
- Fix versions: a PyPI `fix:` value may name a release the package never
  published. Verify `https://pypi.org/pypi/<pkg>/json` before recommending an
  upgrade; if the version is absent, treat it as no fix.
- The default 6h cadence in the quickstart is for new installs; this deployment
  chose one daily run to keep the alert stream quiet.
