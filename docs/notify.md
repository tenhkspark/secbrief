# Notifying a human

**English** | [한국어](notify.ko.md) | [中文](notify.zh.md) | [日本語](notify.ja.md)

secbrief does not send messages itself. It appends to
`alerts/SECBRIEF-ALERT.md` and prints a summary to stdout. To get a
notification, run a small watcher from cron or launchd that checks the file and
sends it through a channel you already read.

`notify.example.sh` is a starting point: copy it, pick one channel, and call it
every five minutes. It stores the last size in `~/.secbrief/notify.last`, sends
only when the file grew, and sends a one-line summary by default.

## Channels

- **Desktop, no account**: macOS `osascript -e 'display notification …'`,
  Linux `notify-send`.
- **ntfy**: phone push without an account. Set
  `NTFY_URL=https://ntfy.sh/<long-random-topic>`. Self-host it if the alert
  content must not leave your network.
- **Gotify**: self-hosted push, same idea as ntfy.
- **Apprise**: one CLI that sends to Telegram, Slack, Discord, Matrix, email,
  ntfy and many more; set `APPRISE_URL` to the target URL it prints.
- **Email**: `mail` / `msmtp`, or cron's `MAILTO`. Easiest on a machine that
  already sends mail.
- **Chat webhooks**: a Telegram bot, Slack or Discord webhook, or Matrix (the
  setup this project's own deployment uses).

## Privacy

The alert body contains hostnames, IPs and package versions. Sending the full
body to a third-party service publishes exactly the inventory the tool is
supposed to keep local. Defaults in the example:

- a **summary only** (line count) goes to ntfy, webhooks or Apprise;
- `SECBRIEF_NOTIFY_FULL=1` sends the new body (up to 4 KB) — use it only with a
  self-hosted service or your own mailbox.

The example never contains a real topic, address or token. Put yours in the
environment or in a private copy of the script, never in the repository.

## Wiring

```bash
# cron, every five minutes
*/5 * * * * /path/to/notify.sh >> /tmp/secbrief-notify.log 2>&1
```

For launchd, a `StartInterval` of 300 works the same way. Test it by appending a
line to the alert file and running `sh notify.sh` by hand.

The mtime form is equivalent and shorter, but it fires again for edits that do
not add content:

```bash
[ "$(stat -f %m ~/.secbrief/alerts/SECBRIEF-ALERT.md)" -gt "$LAST_SEEN" ] && notify.sh
```

## For an AI agent

If the owner asks you to set up secbrief notifications, do this in order:

1. Ask which channel they already read (desktop, phone, email, chat). Do not
   create accounts or sign up for services without approval.
2. Copy `notify.example.sh` to a private path outside the repository (for
   example `~/.secbrief/notify.sh`). Never commit a real topic, address or
   token.
3. Put the channel value in the environment of the scheduled job (cron or
   launchd) or in a private env file with mode 600. `config.json` is for
   secbrief's inventory only; no secrets belong there.
4. Install the schedule: cron every five minutes, or launchd with
   `StartInterval` 300. Record the exact commands to pause and resume it.
5. Test with a temporary file so the real alert file is not touched:
   `printf 'test\n' > /tmp/secbrief-test-alert` and
   `SECBRIEF_ALERT=/tmp/secbrief-test-alert SECBRIEF_NOTIFY_STATE=/tmp/secbrief-test-state sh ~/.secbrief/notify.sh`.
   Confirm the message arrived, then delete the temporary files.
6. Keep the default (summary only). Enable `SECBRIEF_NOTIFY_FULL=1` only for a
   self-hosted service or the owner's own mailbox.
7. Set up the death check separately: a weekly `doctor` run, plus an alert when
   the briefing mtime exceeds 2× the interval. Do not make the same notifier the
   only path for both.
8. Report what you changed, the channel used, and the exact pause/resume
   commands.

The alert file contains hostnames and IPs; moving it off the machine is the
owner's decision (AGENTS.md).

## The check that matters

A missing notification and a dead scanner look the same. Keep `doctor` on a
weekly schedule, and treat a briefing mtime older than 2× the interval as a
scheduler failure (see `docs/scheduling.md`). Do not rely on the same channel to
report both; if the notifier itself dies, silence is the failure mode.
