# 向人发送通知

[English](notify.md) | [한국어](notify.ko.md) | **中文** | [日本語](notify.ja.md)

secbrief 本身不发送消息。它向 `alerts/SECBRIEF-ALERT.md` 追加内容，并把摘要打印到标准输出。要收到通知，请用 cron 或 launchd 运行一个小监视脚本，检查该文件，并通过你已经在读的渠道发送。

`notify.example.sh` 是起点：复制它，选择一个渠道，每五分钟调用一次。它把上次的大小保存在 `~/.secbrief/notify.last`，只在文件变大时发送，默认只发一行摘要。

## 渠道

- **桌面通知，无需账号**：macOS `osascript -e 'display notification …'`，Linux `notify-send`。
- **ntfy**：无需账号的手机推送。设置 `NTFY_URL=https://ntfy.sh/<long-random-topic>`。如果告警内容不能离开你的网络，请自建服务。
- **Gotify**：自建推送，思路与 ntfy 相同。
- **Apprise**：一个 CLI，可发送到 Telegram、Slack、Discord、Matrix、邮件、ntfy 等；把 `APPRISE_URL` 设成它输出的目标 URL。
- **邮件**：`mail` / `msmtp`，或 cron 的 `MAILTO`。在已经能发邮件的机器上最简单。
- **聊天 webhook**：Telegram bot、Slack 或 Discord webhook，或 Matrix（本项目自己的部署使用的方式）。

## 隐私

告警正文包含主机名、IP 和软件包版本。把全文发给第三方服务，等于公开这个工具本应留在本地的清单。示例的默认行为：

- 只把**摘要**（行数）发给 ntfy、webhook 或 Apprise；
- `SECBRIEF_NOTIFY_FULL=1` 发送新的正文（最多 4 KB）——只对自建服务或自己的邮箱使用。

示例中绝不含真实的 topic、地址或 token。把你的值放在环境变量或脚本的私有副本里，绝不要放进仓库。

## 接入

```bash
# cron，每五分钟
*/5 * * * * /path/to/notify.sh >> /tmp/secbrief-notify.log 2>&1
```

launchd 用 `StartInterval` 300 也一样。测试时向告警文件追加一行，再手动运行 `sh notify.sh`。

mtime 写法等价且更短，但内容没增加的编辑也会再次触发：

```bash
[ "$(stat -f %m ~/.secbrief/alerts/SECBRIEF-ALERT.md)" -gt "$LAST_SEEN" ] && notify.sh
```

## 面向 AI 代理

如果所有者让你配置 secbrief 通知，按顺序做：

1. 先问他们已经在读哪个渠道（桌面、手机、邮件、聊天）。未经同意，不要创建账号或注册服务。
2. 把 `notify.example.sh` 复制到仓库外的私有路径（例如 `~/.secbrief/notify.sh`）。绝不提交真实的 topic、地址或 token。
3. 把渠道值放在定时任务（cron 或 launchd）的环境里，或放在权限 600 的私有 env 文件中。`config.json` 只用于 secbrief 的清单，不要放密钥。
4. 安装定时任务：cron 每五分钟，或 launchd 的 `StartInterval` 300。把暂停和恢复的确切命令记录下来。
5. 用临时文件测试，不要动真正的告警文件：`printf 'test\n' > /tmp/secbrief-test-alert` 和 `SECBRIEF_ALERT=/tmp/secbrief-test-alert SECBRIEF_NOTIFY_STATE=/tmp/secbrief-test-state sh ~/.secbrief/notify.sh`。确认消息已送达，然后删除临时文件。
6. 保持默认（只发摘要）。只有自建服务或所有者自己的邮箱才启用 `SECBRIEF_NOTIFY_FULL=1`。
7. 另行设置死亡检查：每周运行一次 `doctor`，并在 briefing 的 mtime 超过 2 倍间隔时告警。不要让同一个通知器成为两者唯一的路径。
8. 报告你改了什么、用了哪个渠道，以及暂停/恢复的确切命令。

告警文件包含主机名和 IP；把它送出机器是所有者才能决定的事（AGENTS.md）。

## 最重要的一项检查

通知没来和扫描器死掉看起来一样。让 `doctor` 每周运行，并把 briefing 的 mtime 超过 2 倍间隔视为调度器故障（见 `docs/scheduling.md`）。不要只靠同一个渠道报告两者；通知器自身死掉时，沉默就是故障的信号。
