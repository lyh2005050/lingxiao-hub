# 凌霄中枢

一个自制的个人导航面板：单文件 Python 后端 + 单页前端，零数据库、零前端构建。

线上实例：<https://629.xiaoye.asia/>

## 它是什么

把每天要开的站点按分组排好（无线电 / SDR、运维面板、开发工具、AI 服务……），
外加实况天气、在线电台和访问统计。整个系统只有两个核心文件，扔到任何一台
装了 Python 3 的机器上就能跑，不需要 nginx、不需要 node、不需要数据库。

## 功能

**前台**

- 分组导航，支持置顶、隐藏、拖拽排序，链接带图标与描述
- 天气卡片：实况 8 项、7 天预报、24 小时曲线、空气质量、生活指数、气象预警
- 在线电台：Jamendo 曲库代理，带缓存，不暴露 client_id 到前端
- 地震目录：接中国地震台网官方目录，展示最近地震的时间、地点、震级、深度与震中距（已发生目录，非实时预警）
- 节点状态：多台 VPS 的 TCP 端口并发探活，显示在线与延迟（只反映端口可达性）
- 短波传播：取 NOAA SWPC 的 F10.7、Kp、太阳风与 IMF Bz，按经验模型估算 80m–10m 各波段可通性，并列出 KiwiSDR 公共节点在线与占用人数
- 到期看板：TLS 直连读证书到期日 + RDAP 查域名注册到期，临近到期标红
- AI 助手（后台内，默认停用）：仅后台会话可用，后端代理调用 DeepSeek，页面不接触 API key，限长限条数并按 IP 限流；在后台「维护」页勾选启用并保存
- 访问统计与最近访问日志
- 200+ 套配色可选，深浅色跟随系统
- 节日自动换肤（跨年、春节等）

**后台**（`/admin`）

- 链接管理：增删改、分组、置顶、隐藏
- 外观：主题配色、公告、站点标题与页脚
- 统计：访问量、来源、Top 路径、爬虫识别
- 运维：定时维护窗口（到点自动 503 挂维护页，过点自动恢复）、手动上下线
- 必应站长对接：经 API Key 推送 URL、提交 Sitemap，查看提交配额、Sitemap 抓取状态与逐页索引/抓取情况（后台鉴权；未配 key 时关闭）
- 登录用 PBKDF2-SHA256 加盐哈希校验，`admin.json` 里不存明文

**健壮性**

- 四层看门狗：systemd `WatchdogSec` 喂狗、进程内看门狗线程、crontab 探活重启、内核 `softdog`
- HTTPS 可选：证书存在就起 443，缺失自动降级只跑 HTTP，不影响面板

## 快速开始

```bash
git clone https://github.com/lyh2005050/lingxiao-hub.git
cd lingxiao-hub

cp .env.example .env
chmod 600 .env
vim .env          # 至少改掉 ADMIN_PASS

python3 serve.py  # 默认监听 80，需要 root；改 PORT=8080 可免 root 试跑
```

打开 `http://localhost/`，后台在 `/admin`。

## 环境变量

全部通过 `.env` 注入，缺哪个就关掉哪块功能，站点本身照常启动。

| 变量 | 默认 | 说明 |
| --- | --- | --- |
| `PORT` | `80` | 监听端口 |
| `WATCHDOG_SEC` | `30` | systemd 看门狗超时秒数 |
| `ADMIN_USER` | `admin` | 后台用户名，仅首次生成 `admin.json` 时生效 |
| `ADMIN_PASS` | `admin` | 后台密码，**务必修改** |
| `JM_CLIENT_ID` | 空 | Jamendo 音乐，留空则不显示音乐模块 |
| `JM_LIMIT` | `12` | 展示曲目数 |
| `JM_CACHE_TTL` | `300` | 榜单缓存秒数，省接口额度 |
| `SENSE_UID` | 空 | 心知天气公钥，与 `SENSE_KEY` 同时填写后启用（签名鉴权，私钥不下发前端） |
| `SENSE_KEY` | 空 | 心知天气私钥，签名方式请求不出现在 URL |
| `SENSE_HOST` | `https://api.seniverse.com` | 心知 API 基址，一般无需改 |
| `SENSE_TTL` | `1800` | 签名有效期秒，默认 30 分钟 |
| `SENSE_TIMEOUT` | `10` | 心知上游请求超时秒数 |
| `EQ_CACHE_TTL` | `300` | 地震目录缓存秒数 |
| `EQ_LIMIT` | `10` | 前台展示地震条数 |
| `EQ_MIN_MAG` | `0` | 最小震级过滤 |
| `EQ_LOC` | `111.70,40.79` | 参照坐标（呼和浩特赛罕区），用于估算震中距 |
| `NODES_FILE` | `nodes.json` | 节点清单，字段 name/host/port/note；缺失回落内置默认 |
| `NODES_CACHE_TTL` | `30` | 节点探测结果缓存秒数 |
| `NODES_TIMEOUT` | `3` | 单节点探测超时秒数 |
| `SP_CACHE_TTL` | `600` | 传播参数缓存秒数 |
| `SP_TZ_OFFSET` | `8` | 判定昼夜用的时区偏移 |
| `KIWI_FILE` | `kiwi.json` | KiwiSDR 节点清单，字段 name/host/port |
| `KIWI_CACHE_TTL` | `60` | KiwiSDR 探活缓存秒数 |
| `KIWI_TIMEOUT` | `6` | 单节点探活超时秒数 |
| `DOMAINS_FILE` | `domains.json` | 到期看板清单，字段 name/host/port/domain；host 留空只查域名到期 |
| `DOM_CACHE_TTL` | `21600` | 到期信息缓存秒数 |
| `DS_KEY` | 空 | DeepSeek API Key；后台「维护」页启用 AI 助手后生效，留空返回 503 |
| `DS_HOST` | `https://api.deepseek.com` | AI 接口地址，可换第三方 OpenAI 兼容平台 |
| `DS_MODEL` | `deepseek-chat` | 模型名，另可选 `deepseek-reasoner` |
| `DS_MAX_TOKENS` | `1024` | 单次回复最大 token |
| `DS_TIMEOUT` | `25` | 上游请求超时秒数 |

> AI 助手的启用开关不读环境变量，保存在后台维护配置 `ai_enabled`（默认关闭）；公开前台不放入口，`/api/ai` 仅后台会话可调用。

## 部署

两种方式：一键脚本（推荐），或者手动几步。都假设目标是台 Linux 服务器，
已经装了 Python 3.8+ 和 systemd。

### 方式一：一键脚本

仓库根目录的 `deploy.sh` 负责上传、装服务、建 `.env`、健康检查。先把 SSH 密钥配好
（脚本不存密码）：

```bash
git clone https://github.com/lyh2005050/lingxiao-hub.git
cd lingxiao-hub
chmod +x deploy.sh

# 首次部署，最后一个参数是 SSH 端口，省略则用 22
./deploy.sh root@203.0.113.10 install 22

# 之后改代码，推上去再拉下来，一条命令更新
./deploy.sh root@203.0.113.10 update

# 出问题先看这两个
./deploy.sh root@203.0.113.10 status
./deploy.sh root@203.0.113.10 logs 80

# 卸载服务（文件保留在 /opt/dashy）
./deploy.sh root@203.0.113.10 uninstall
```

`install` 会做这些事：建 `/opt/dashy`、上传 8 个运行文件、装
`dashy.service` 和挂 `.env` 的 drop-in、生成初始 `.env`（`chmod 600`）、
`daemon-reload` + `enable --now`，最后 curl 一次本机端口确认返回 200。

远端目录和服务名可以改：

```bash
APP_DIR=/srv/hub SERVICE=nav ./deploy.sh root@203.0.113.10 install
```

`update` 会先把 `serve.py`、`index.html`、`site.json` 备份成 `.bak-时间戳`
再覆盖，出问题直接 `mv` 回去重启就行。

### 方式二：手动

```bash
sudo mkdir -p /opt/dashy
sudo cp serve.py index.html maintenance.html site.json robots.txt sitemap.xml \
        watchdog-check.sh wd-watchdog.py /opt/dashy/
sudo cp .env.example /opt/dashy/.env
sudo chmod 600 /opt/dashy/.env
sudo vim /opt/dashy/.env                  # 至少改 ADMIN_PASS

sudo cp systemd/dashy.service /etc/systemd/system/
sudo mkdir -p /etc/systemd/system/dashy.service.d
sudo tee /etc/systemd/system/dashy.service.d/env.conf >/dev/null <<'EOF'
[Service]
EnvironmentFile=-/opt/dashy/.env
EOF

sudo systemctl daemon-reload
sudo systemctl enable --now dashy
curl -I http://127.0.0.1/

# 看门狗：每分钟探活后端，连续 3 次失败自动重启 dashy，事件写入 watchdog-check.log
( crontab -l; echo '* * * * * /opt/dashy/watchdog-check.sh >> /opt/dashy/watchdog-check.log 2>&1' ) | crontab -
```

`systemd/dashy.service` 里已经接好 `EnvironmentFile=-/opt/dashy/.env`，
前面那个减号表示文件不存在也不报错。注意 `WorkingDirectory` 和 `ExecStart`
写死了 `/opt/dashy`，换目录要同步改单元文件。

### 端口与权限

默认 `PORT=80`，低于 1024 需要 root，所以服务以 root 跑。不想给 root 就
在 `.env` 里改 `PORT=8080`，前面挂 nginx 或 CDN 反代。

### HTTPS

证书存在就起 443，不存在只跑 HTTP，面板照常可用。想开的话把证书放成：

```
/opt/dashy/cert/fullchain.pem
/opt/dashy/cert/privkey.pem      # chmod 600
```

重启服务即可。自签证书能跑，但浏览器会警告；正经用建议上 Let's Encrypt，
手机端在 NAT 后没法走 HTTP-01 的话就用 DNS-01。

### 反向代理参考

nginx 只做 TLS 终结和转发，不碰内容：

```nginx
server {
    listen 443 ssl http2;
    server_name nav.example.com;
    ssl_certificate     /etc/letsencrypt/live/nav.example.com/fullchain.pem;
    ssl_certificate_key /etc/letsencrypt/live/nav.example.com/privkey.pem;

    location / {
        proxy_pass http://127.0.0.1:8080;
        proxy_set_header Host $host;
        proxy_set_header X-Real-IP $remote_addr;
        proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
        proxy_set_header X-Forwarded-Proto $scheme;
        proxy_read_timeout 3600s;   # SSE 长连接需要
    }
}
```

后端读 `X-Forwarded-For` 取真实 IP，反代别忘了带这个头，否则统计里全是 127.0.0.1。

### 升级与回滚

```bash
cd lingxiao-hub && git pull
./deploy.sh root@203.0.113.10 update     # 自动备份成 .bak-时间戳

# 回滚
ssh root@203.0.113.10
cd /opt/dashy && cp serve.py.bak-20261209-210136 serve.py
systemctl restart dashy
```

## 关于仓库里没有的东西

以下内容按设计**不入库**，需要你自己准备：

- `admin.json`：后台账号哈希，首次启动自动生成
- `maintain.json`：维护窗口状态，运行时写入
- `cert/`：TLS 证书与私钥
- `fonts/`：页面用的装饰字体。原版使用商业授权字体，未随源码分发；
  放一个 `fonts/huakang-girl.woff2` 进去即可恢复，或者改 `index.html`
  里的 `font-family` 换成任意系统字体
- `.env`：所有密钥

> `site.json` 入库的是示例配置（20 条公开站点）。你自己的真实导航条目在服务器上，
> 改它请走后台「链接管理」，不用改仓库。

## 安全提醒

- `ADMIN_PASS` 的默认值只是为了让服务能启动，**暴露到公网前必须改**
- 面板默认只走 HTTP。挂到 CDN 后面时，源站可以只监听内网，回源协议按需配置
- 天气、音乐的 Key 都有免费额度，泄露只会消耗你的配额，但仍建议放进 `.env`

## 技术栈

Python 3 标准库 `http.server`（`ThreadingHTTPServer`）、`hashlib`、`ssl`、`urllib`，
前端原生 HTML/CSS/JS 无框架无构建，数据落 JSON 文件。

## 安卓壳（APK）

`android-shell/` 是一个最小 WebView 安卓壳：安装包只内嵌一个 WebView，
启动后加载线上站点，**不打包 Python 后端与接口服务**，天气、节点、统计等数据仍走服务器。

- 调试包链路：`.github/workflows/apk-build.yml`，push 到 main、提 PR 或手动触发（workflow_dispatch）
- 调试包产物：CI 产物名 `lingxiao-debug-apk`，路径 `android-shell/app/build/outputs/apk/debug/app-debug.apk`
- 发行版链路：`.github/workflows/release-apk.yml`，推送 `v*` 标签即自动构建签名 release APK 并挂到对应 GitHub Release
- 包名 `asia.xiaoye.lingxiao`，debug 包名带 `.debug` 后缀；最低 Android 7.0（minSdk 24）
- 改站点地址：编辑 `android-shell/app/src/main/res/values/strings.xml` 里的 `site_url`
- 壳工程不参与本地构建，所有 APK 都由 GitHub Actions 出包

### 发版方式

1. 先在 `android-shell/app/build.gradle` 里改 `versionCode` / `versionName`；
2. 提交并推上 main，然后打标签推送，例如：
   ```bash
   git tag v1.0.0
   git push origin v1.0.0
   ```
3. workflow 自动还原签名密钥库、构建 `app-release.apk`，并上传为该 Release 的资产；
4. 签名密钥库与密码只存 GitHub Secrets，不入库；本地不留 `key.properties`。

## Windows 桌面壳（Electron）

`electron-shell/` 是一个最小 Electron 远程壳：安装包只内嵌一个浏览器窗口，
启动后加载线上站点，**不打包 Python 后端与接口服务**，天气、节点、统计等数据仍走服务器。

- 链路：`.github/workflows/release-desktop.yml`，push 到 `v*` 标签或手动触发（workflow_dispatch）
- 产物：NSIS 安装包 `lingxiao-desktop-<version>-setup.exe` 与便携版 `lingxiao-desktop-<version>-portable.exe`，x64（下载文件名用 ASCII，避免中文在 Release 名中被剥离）
- 手动触发产物名 `lingxiao-windows-exe`，保留 14 天；标签触发时自动挂到对应 GitHub Release
- 应用 ID `asia.xiaoye.lingxiao`；站内链接留在窗口，站外链接交给系统默认浏览器
- 改站点地址：编辑 `electron-shell/main.js` 里的 `SITE_URL`
- 壳工程不参与本地构建，所有安装包都由 GitHub Actions（windows-latest）出包
- 代码签名：CI 从 `WIN_CERT_BASE64` / `WIN_CERT_PASSWORD` 还原自签 p12，构建时自动 Authenticode 签名；当前为**自签**，他人端状态仍可能为不受信，对外免警告需更换 CA 证书

### 发版方式

1. 在 `electron-shell/package.json` 里改 `version`；
2. 提交并推上 main，然后打标签推送（与 APK 共用同一标签），例如：
   ```bash
   git tag v1.1.0
   git push origin v1.1.0
   ```
3. workflow 在 windows runner 上 `npm ci` 后构建 NSIS 安装包与便携版，并上传为该 Release 的资产。

## 许可

Apache License 2.0，允许商用。

你可以自由地：

- **商用**——拿去做产品、做服务、在公司内部署，不需要付费也不需要授权
- **修改**——改代码、改样式、砍功能、加功能
- **二次分发**——原样或改造后发布，闭源分发也可以
- **私人使用**——自己搭着玩

需要做的只有三件：

1. 保留 `LICENSE` 和 `NOTICE` 文件
2. 保留原版权声明
3. 修改过的文件标注出来（比如在文件头写一句"Modified by xxx"）

许可证还附带专利授权，用的人不会被反诉专利侵权。软件按"现状"提供，不承担使用后果。

`LICENSE` 采用中英对照：上半部分英文原文，下半部分中文参考译文。两者表述如有出入，以英文原文为准。