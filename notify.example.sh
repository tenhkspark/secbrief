#!/bin/sh
# notify.example.sh — send a short notification when the secbrief alert file grows.
#
# Copy this file, choose ONE channel below (env var or edit), and call it every
# five minutes from cron or launchd. See docs/notify.md.
#
#   NTFY_URL=https://ntfy.sh/YOUR_LONG_RANDOM_TOPIC      # phone push
#   APPRISE_URL=discord://YOUR_WEBHOOK_ID/YOUR_WEBHOOK_TOKEN
#   SECBRIEF_MAIL_TO=you@example.com                     # needs mail/msmtp
#
# Default sends only a line count. SECBRIEF_NOTIFY_FULL=1 sends the new body
# (up to 4 KB) — keep that for a self-hosted service or your own mailbox.
set -u

ALERT=${SECBRIEF_ALERT:-$HOME/.secbrief/alerts/SECBRIEF-ALERT.md}
STATE=${SECBRIEF_NOTIFY_STATE:-$HOME/.secbrief/notify.last}

[ -f "$ALERT" ] || exit 0

size=$(wc -c < "$ALERT" | tr -d ' ')
last=$(cat "$STATE" 2>/dev/null || echo 0)
case "$last" in
  ''|*[!0-9]*) last=0 ;;
esac
# A rotated or truncated file restarts the window.
if [ "$size" -lt "$last" ]; then
  last=0
fi
[ "$size" -le "$last" ] && exit 0

new_lines=$(tail -c "+$((last + 1))" "$ALERT" | wc -l | tr -d ' ')
summary="secbrief: ${new_lines} new alert line(s). Open briefing.md on the machine."
body="$summary"
if [ "${SECBRIEF_NOTIFY_FULL:-0}" = "1" ]; then
  body=$(tail -c "+$((last + 1))" "$ALERT" | head -c 4000)
fi

if [ -n "${NTFY_URL:-}" ]; then
  printf '%s' "$body" | curl -fsS -H "Title: secbrief" --data-binary @- "$NTFY_URL" >/dev/null || exit 1
elif [ -n "${APPRISE_URL:-}" ]; then
  command -v apprise >/dev/null 2>&1 || exit 1
  apprise -t "secbrief" -b "$body" "$APPRISE_URL" >/dev/null || exit 1
elif [ -n "${SECBRIEF_MAIL_TO:-}" ]; then
  command -v mail >/dev/null 2>&1 || exit 1
  printf '%s\n' "$body" | mail -s "secbrief alert" "$SECBRIEF_MAIL_TO" || exit 1
elif [ "$(uname -s)" = "Darwin" ]; then
  osascript -e "display notification \"$summary\" with title \"secbrief\"" >/dev/null || exit 1
else
  command -v notify-send >/dev/null 2>&1 || exit 1
  notify-send "secbrief" "$summary" || exit 1
fi

printf '%s' "$size" > "$STATE"
