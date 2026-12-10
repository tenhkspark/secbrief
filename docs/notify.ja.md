# 人に通知する

[English](notify.md) | [한국어](notify.ko.md) | [中文](notify.zh.md) | **日本語**

secbriefは自分でメッセージを送りません。`alerts/SECBRIEF-ALERT.md` に追記し、標準出力に要約を出します。通知にしたい場合は、cronかlaunchdで小さな監視役を回し、ファイルを確認して、すでに読んでいるチャネルに送ります。

`notify.example.sh` が出発点です。コピーして1つチャネルを選び、5分ごとに呼びます。最後のサイズを `~/.secbrief/notify.last` に保存し、ファイルが増えた時だけ送り、既定では1行の要約だけを送ります。

## チャネル

- **デスクトップ（アカウント不要）**: macOS `osascript -e 'display notification …'`、Linux `notify-send`
- **ntfy**: アカウント不要のスマホプッシュ。`NTFY_URL=https://ntfy.sh/<長いランダムtopic>`。アラート本文をネットワーク外に出したくないなら自前でホスト
- **Gotify**: 自前ホストのプッシュ。ntfyと同じ考え
- **Apprise**: Telegram / Slack / Discord / Matrix / メール / ntfyなどを1つのCLIで送れる。`APPRISE_URL` に表示されたURLを設定
- **メール**: `mail` / `msmtp`、またはcronの`MAILTO`。すでにメールを送れる機械なら一番簡単
- **チャットのwebhook**: Telegram bot、Slack / Discordのwebhook、Matrix（このプロジェクトの配備で使っている形）

## プライバシー

アラート本文にはホスト名・IP・パッケージ版が入ります。全文を第三者サービスに送ると、ツールが手元に保つはずのインベントリを公開することになります。exampleの既定:

- ntfy / webhook / Appriseには **要約だけ**（行数）
- `SECBRIEF_NOTIFY_FULL=1` で新しい本文（最大4KB）を送る。自前ホストか自分のメールボックスだけに使う

exampleには実際のtopic・アドレス・トークンは入っていません。自分の値は環境変数か、リポジトリ外のprivateコピーに入れること。

## 配線

```bash
# cron、5分ごと
*/5 * * * * /path/to/notify.sh >> /tmp/secbrief-notify.log 2>&1
```

launchdなら `StartInterval` 300で同じ。アラートファイルに1行追記して `sh notify.sh` を手で実行すればテストできます。

mtime方式は同じ意味で短いが、内容が増えない編集でも再発火します:

```bash
[ "$(stat -f %m ~/.secbrief/alerts/SECBRIEF-ALERT.md)" -gt "$LAST_SEEN" ] && notify.sh
```

## AIエージェント向け

ownerから「secbriefの通知を設定して」と言われたら、次の順で:

1. すでに読んでいるチャネルを聞く（デスクトップ、スマホ、メール、チャット）。アカウント作成やサービスの登録は、承認なくしない
2. `notify.example.sh` をリポジトリ外のprivateなパス（例: `~/.secbrief/notify.sh`）にコピーする。実際のtopic・アドレス・トークンはコミットしない
3. チャネルの値は、cron / launchdジョブの環境か、mode 600のprivateなenvファイルに置く。`config.json` はsecbriefのインベントリ用で、秘密は入れない
4. スケジュールを入れる: cronなら5分ごと、launchdなら `StartInterval` 300。停止と再開の正確なコマンドを書き残す
5. 本物のアラートファイルを触らず、一時ファイルでテストする: `printf 'test\n' > /tmp/secbrief-test-alert` と `SECBRIEF_ALERT=/tmp/secbrief-test-alert SECBRIEF_NOTIFY_STATE=/tmp/secbrief-test-state sh ~/.secbrief/notify.sh`。メッセージが届いたことを確認して、一時ファイルを消す
6. 既定（要約だけ）を保つ。`SECBRIEF_NOTIFY_FULL=1` は自前ホストかowner自身のメールボックスにだけ
7. 死亡検知は別に組む: 週次の `doctor` と、briefingのmtimeが2×intervalを超えた時のアラート。同じ通知役を唯一の経路にしない
8. 変更内容・使ったチャネル・停止/再開コマンドを報告する

アラートファイルにはホスト名・IPが入るので、機械の外に送るかどうかはownerの判断（AGENTS.mdの規則）。

## いちばん大事な検査

通知が来ないことと、スキャナが死んでいることは同じに見えます。`doctor` を週次で回し、briefingのmtimeがintervalの2倍より古い時はスケジューラの故障として扱う（`docs/scheduling.md`）。両方を同じチャネルだけで報告しない。通知役自体が死ぬと、沈黙が故障の形になります。
