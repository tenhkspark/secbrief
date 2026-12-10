# Publishing checklist (for the maintainer)

The repo is intentionally push-ready with **no remote configured**. Publishing
is a separate, deliberate step.

## Pre-flight (all done — re-verify after any change)

```bash
# 1. offline tests
python3 -m unittest tests.test_secbrief

# 2. personal-data scan (must return nothing; use YOUR own names/IPs here)
git grep -nE "([0-9]{1,3}\.){3}[0-9]{1,3}" -- . | grep -vE "192\.0\.2\.10|127\.0\.0\.1|0\.0\.0\.0"
git grep -inE "<your-username>|<your-hostname>|<your-mail-domain>" -- .

# 3. nothing private tracked
git status --short          # config.json / state/ / cache/ / alerts/ must stay ignored
git ls-files | grep -E "config\.json$|state/|cache/|alerts/" && echo "LEAK" || echo "OK"

# 4. author is the public handle with GitHub's noreply address
git log --format='%an <%ae>' | sort -u
```

## Publish (when approved)

```bash
gh repo create secbrief --public --source=. --remote=origin   # creates only
git push -u origin main
gh run list --repo <owner>/secbrief --limit 1    # CI must go green
```

Replace `secbrief` with `<owner>/secbrief` to publish under an organization.
A push is not a publish until the test workflow has completed green.

## Release

`CHANGELOG.md` carries the change list; bump `VERSION` in `secbrief.py` in
the same commit.

```bash
git tag -a vX.Y.Z -m "vX.Y.Z"
git push origin vX.Y.Z
gh release create vX.Y.Z --title "vX.Y.Z — ..." --notes-file /tmp/notes.md
```

- Verify the tag sha equals `git rev-parse main`, and read the release page
  back over HTTP before announcing it.
- Author identity: the `tenhkspark` GitHub handle with its noreply address
  (`gh api user --jq .id` prints the numeric id that starts the address).

## Notes

- License: MIT, copyright tenhkspark.
- Data: fetched at runtime from OSV.dev (CC-BY-4.0) and CISA KEV (public
  domain); nothing is redistributed by the repo.
- No secrets exist in this project: all three sources are keyless.
