# 사람에게 알리기

[English](notify.md) | **한국어** | [中文](notify.zh.md) | [日本語](notify.ja.md)

secbrief는 메시지를 직접 보내지 않습니다. `alerts/SECBRIEF-ALERT.md`에 내용을 덧붙이고 표준 출력으로 요약을 출력합니다. 알림을 받으려면 cron이나 launchd로 작은 감시 스크립트를 돌려 파일을 확인하고, 이미 읽고 있는 채널로 보내세요.

`notify.example.sh`는 출발점입니다. 복사한 뒤 채널 하나를 골라 5분마다 호출하세요. 마지막 크기를 `~/.secbrief/notify.last`에 저장하고, 파일이 커졌을 때만 보내며, 기본값은 한 줄 요약입니다.

## 채널

- **데스크톱, 계정 불필요**: macOS `osascript -e 'display notification …'`, Linux `notify-send`.
- **ntfy**: 계정 없이 쓰는 휴대폰 푸시. `NTFY_URL=https://ntfy.sh/<long-random-topic>`를 설정하세요. 알림 내용이 네트워크 밖으로 나가면 안 된다면 직접 호스팅하세요.
- **Gotify**: 직접 호스팅하는 푸시. ntfy와 같은 개념입니다.
- **Apprise**: Telegram, Slack, Discord, Matrix, 이메일, ntfy 등으로 보내는 하나의 CLI입니다. `APPRISE_URL`을 그것이 출력하는 대상 URL로 설정하세요.
- **이메일**: `mail` / `msmtp`, 또는 cron의 `MAILTO`. 이미 메일을 보내는 머신에서 가장 쉽습니다.
- **채팅 webhook**: Telegram bot, Slack 또는 Discord webhook, 또는 Matrix(이 프로젝트 자체 배포에서 쓰는 구성).

## 개인정보 보호

알림 본문에는 호스트 이름, IP, 패키지 버전이 들어 있습니다. 본문 전체를 제3자 서비스로 보내면 이 도구가 로컬에 보관해야 할 인벤토리를 그대로 공개하는 셈입니다. 예제의 기본값:

- **요약만**(줄 수) ntfy, webhook, Apprise로 보냅니다.
- `SECBRIEF_NOTIFY_FULL=1`은 새 본문(최대 4 KB)을 보냅니다. 직접 호스팅하는 서비스나 본인 메일함에만 쓰세요.

예제에는 실제 topic, 주소, token이 들어 있지 않습니다. 실제 값은 환경 변수나 스크립트의 비공개 사본에 두고, 저장소에는 절대 넣지 마세요.

## 연결 구성

```bash
# cron, 5분마다
*/5 * * * * /path/to/notify.sh >> /tmp/secbrief-notify.log 2>&1
```

launchd는 `StartInterval` 300으로 같은 방식입니다. 알림 파일에 한 줄을 덧붙이고 `sh notify.sh`를 직접 실행해 테스트하세요.

mtime 방식은 같은 뜻이고 더 짧지만, 내용이 늘지 않는 편집에서도 다시 실행됩니다:

```bash
[ "$(stat -f %m ~/.secbrief/alerts/SECBRIEF-ALERT.md)" -gt "$LAST_SEEN" ] && notify.sh
```

## AI 에이전트를 위한 안내

소유자가 secbrief 알림을 설정해 달라고 하면 다음 순서로 하세요:

1. 이미 읽고 있는 채널을 묻습니다(데스크톱, 휴대폰, 이메일, 채팅). 승인 없이 계정을 만들거나 서비스에 가입하지 마세요.
2. `notify.example.sh`를 저장소 밖의 비공개 경로(예: `~/.secbrief/notify.sh`)로 복사합니다. 실제 topic, 주소, token을 커밋하지 마세요.
3. 채널 값은 예약 작업(cron 또는 launchd)의 환경이나 권한 600의 비공개 env 파일에 둡니다. `config.json`은 secbrief 인벤토리용이며, 비밀은 넣지 않습니다.
4. 예약을 설치합니다: cron은 5분마다, launchd는 `StartInterval` 300. 일시정지와 재개에 필요한 정확한 명령을 기록해 둡니다.
5. 실제 알림 파일을 건드리지 않고 임시 파일로 테스트합니다: `printf 'test\n' > /tmp/secbrief-test-alert` 그리고 `SECBRIEF_ALERT=/tmp/secbrief-test-alert SECBRIEF_NOTIFY_STATE=/tmp/secbrief-test-state sh ~/.secbrief/notify.sh`. 메시지가 도착했는지 확인한 뒤 임시 파일을 지웁니다.
6. 기본값(요약만)을 유지합니다. `SECBRIEF_NOTIFY_FULL=1`은 직접 호스팅하는 서비스나 소유자 본인의 메일함에만 켭니다.
7. 사망 점검은 따로 구성합니다: 주 1회 `doctor` 실행, 그리고 briefing의 mtime이 간격의 2배를 넘으면 알림. 같은 알림기를 둘의 유일한 경로로 쓰지 마세요.
8. 바꾼 내용, 사용한 채널, 일시정지/재개 명령을 보고합니다.

알림 파일에는 호스트 이름과 IP가 들어 있으므로, 기기 밖으로 보낼지는 소유자가 결정합니다(AGENTS.md).

## 가장 중요한 점검

알림이 오지 않는 것과 스캐너가 죽은 것은 똑같이 보입니다. `doctor`를 주 1회 돌리고, briefing의 mtime이 간격의 2배보다 오래되면 스케줄러 고장으로 처리하세요(`docs/scheduling.md`). 둘을 같은 채널로만 보고하지 마세요. 알림기 자체가 죽으면 침묵이 곧 고장 신호입니다.
