# Changelog

All notable changes to secbrief are recorded here. Versions are
`vMAJOR.MINOR.PATCH`.

## Unreleased

### Added

- `docs/notify.md` (with Japanese, Chinese and Korean editions) and
  `notify.example.sh`: channel recipes, an agent-facing setup procedure, and a
  watcher that sends only a line count by default, with the full alert body as
  an opt-in.

### Changed

- **`briefing.md` now holds only 要対応** (plus the coverage header): the
  long `推奨` and `観察` lists go to `briefing-recommend.md` and
  `briefing-observe.md` next to it, linked from a `## 詳細` section. The
  single-file layout (推奨/観察 inside `briefing.md`) is still what
  `render_briefing(..., details_dir=None)` produces for callers that pass no
  directory; `run` passes its output dir so real runs split.
- README (en/ja/zh/ko) scheduling section: the code and `output_dir` are
  separate, and where the split files are written.
- `docs/operations.md` and `docs/scheduling.md`: reference-deployment notes
  (daily 05:00, multi-interpreter `python_envs`, the macOS Local Network
  Permission pitfall, alert forwarding, KEV/`accepted` policy).
- `.gitignore`: ignore `.worktrees/` so local worktrees never enter a commit.

### Fixed

- **`inv_pip` inherited `PYTHONPATH`/`PYTHONHOME`.** `pip list` ran with the
  parent's environment, so a shell wrapper that set `PYTHONPATH` made one
  interpreter's inventory include another's editable installs (an editable
  `hermes-agent 0.0.0` appeared with 30+ advisories). The child env now drops
  both variables.
- **A degraded run posted an empty alert.** `render_alert` only rendered
  `要対応*` and `推奨` rows, so the `点検失敗（degraded）` row was dropped and the
  appended block carried nothing but the header and the briefing pointer — the
  one alert that says "the scan failed" arrived blank. It now prints the row
  plus up to five one-line reasons (`errors`), with newlines flattened.

## v0.1.1 — 2026-12-10

Fixes from an audit of v0.1.0. No new data sources: still the same three
keyless feeds (OSV.dev, CISA KEV, formulae.brew.sh), deterministic matching,
and no telemetry.

### Fixed

- **Homebrew was silently unwatched under launchd.** launchd runs with
  `PATH=/usr/bin:/bin:/usr/sbin:/sbin`, so `brew` was not found and a run
  reported `brew=0 watched` with no error. secbrief now falls back to
  `/opt/homebrew/bin/brew` and `/usr/local/bin/brew`.
- **Multiple installed keg versions reported the oldest.** A line such as
  `python@3.14 3.14.0 3.14.1` now reports the newest token (`3.14.1`).
- **`max_detail_fetch` counted cache hits as fetches**, so a warm cache could
  defer work it did not need to defer. Cache hits no longer count against the
  cap and are shown separately in the briefing header.
- **`apt-get -s upgrade` failures were swallowed** by a `| grep || true`
  pipeline: the exit code was always 0, so a broken apt looked like "no fixes
  anywhere". A non-zero exit is now a degraded run.
- **The OSV detail cache never expired**, so an advisory that later gained a
  fixed version or a CVE alias kept its old answer. Entries now expire after
  `cache_ttl_days` (default 7) and are written atomically.
- **KEV escalation checked only the first CVE alias.** Every alias is checked.
- **Accepted `推奨（accepted）` rows were not rendered**: the section filter
  used an exact string match, so these rows vanished from the briefing.
- **Ubuntu release matching missed `:LTS` ecosystems** (for example
  `Ubuntu:24.04:LTS`), so the distro-exact fixed version could be lost.
- **`paste` shipped hostnames and IPs by default.** It now anonymizes
  (`host-N`, `~`, `<IP>`) unless `--no-anonymize` is passed.
- Added `tests/__init__.py` so `python3 -m unittest tests.test_secbrief`
  resolves the local package (a site-packages `tests` module shadowed it).

### Added

- Eight regression tests pinning the fixes above (22 → 30 tests total).
- `cache_ttl_days` in `config.example.json`.
- GitHub Actions CI: unit tests on Python 3.9 (Ubuntu 22.04), 3.12 and 3.13
  (Ubuntu latest) and 3.12 on macOS, plus a CLI smoke (`--help`, and `doctor`
  against an empty HOME).
- A bug-report issue form that asks for the failing route, OS/Python and a
  repro with placeholder names instead of real ones.
- This changelog.

### Changed

- `AGENTS.md` is now five rules and points at `docs/operations.md` for the
  procedures that used to live inline.
- `docs/scheduling.md` notes how to reload the launchd plist after editing it.

## v0.1.0 — 2026-10-25

- First public version: an inventory of local Python environments, Homebrew
  formulae and Debian/Ubuntu hosts over SSH; OSV.dev matching that reports the
  distro fixed version; CISA KEV escalation; a deterministic briefing and an
  append-only alert file; `doctor`; `paste` for LLM explanation; launchd and
  cron scheduling docs; README in four languages.
