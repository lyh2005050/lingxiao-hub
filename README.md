# 凌霄中枢

一个自制的个人导航面板：单文件 Python 后端 + 单页前端，零数据库、零前端构建。

线上实例：<https://629.chenfei.tech/>

## 它是什么

把每天要开的站点按分组排好（无线电 / SDR、运维面板、开发工具、AI 服务……），
外加实况天气、在线电台和访问统计。整个系统只有两个核心文件，扔到任何一台
装了 Python 3 的机器上就能跑，不需要 nginx、不需要 node、不需要数据库。

## 功能

**前台**

- 分组导航，支持置顶、隐藏、拖拽排序，链接带图标与描述
- 天气卡片：实况 8 项、7 天预报、24 小时曲线、空气质量、生活指数、气象预警
- 在线电台：Jamendo 曲库代理，带缓存，不暴露 client_id 到前端
- 访问统计与最近访问日志
- 200+ 套配色可选，深浅色跟随系统
- 节日自动换肤（跨年、春节等）

**后台**（`/admin`）

- 链接管理：增删改、分组、置顶、隐藏
- 外观：主题配色、公告、站点标题与页脚
- 统计：访问量、来源、Top 路径、爬虫识别
- 运维：定时维护窗口（到点自动 503 挂维护页，过点自动恢复）、手动上下线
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
| `QW_KEY` | 空 | 和风天气 API Key，留空则天气模块无数据 |
| `QW_HOST` | `devapi.qweather.com` | 和风接口域名，专属订阅填自己的 |
| `IN_TRIGGER_TOKEN` | 空 | 触发 `/api/indexnow` 的令牌，留空则接口关闭 |
| `IN_KEY` | 空 | IndexNow 密钥，根目录需放同名 `{key}.txt` |
| `IN_SITE` | `https://example.com` | 站点地址，IndexNow 提交时用 |
| `IN_HOST` | `example.com` | 对应主机名，需与 `IN_SITE` 一致 |

## 部署为服务

```bash
sudo mkdir -p /opt/dashy
sudo cp -r . /opt/dashy/
sudo cp systemd/dashy.service /etc/systemd/system/
sudo systemctl daemon-reload
sudo systemctl enable --now dashy
```

`systemd/dashy.service` 里已经接好 `EnvironmentFile=-/opt/dashy/.env`，
前面那个减号表示文件不存在也不报错。

## 关于仓库里没有的东西

以下内容按设计**不入库**，需要你自己准备：

- `admin.json`：后台账号哈希，首次启动自动生成
- `maintain.json`：维护窗口状态，运行时写入
- `cert/`：TLS 证书与私钥
- `fonts/`：页面用的装饰字体。原版使用商业授权字体，未随源码分发；
  放一个 `fonts/huakang-girl.woff2` 进去即可恢复，或者改 `index.html`
  里的 `font-family` 换成任意系统字体
- `BingSiteAuth.xml`、`{indexnow-key}.txt`：搜索引擎验证文件，换成你自己账号生成的
- `.env`：所有密钥

> `site.json` 入库的是示例配置（20 条公开站点）。你自己的真实导航条目在服务器上，
> 改它请走后台「链接管理」，不用改仓库。

## 安全提醒

- `ADMIN_PASS` 的默认值只是为了让服务能启动，**暴露到公网前必须改**
- 面板默认只走 HTTP。挂到 CDN 后面时，源站可以只监听内网，回源协议按需配置
- 天气、音乐、IndexNow 的 Key 都有免费额度，泄露只会消耗你的配额，但仍建议放进 `.env`

## 技术栈

Python 3 标准库 `http.server`（`ThreadingHTTPServer`）、`hashlib`、`ssl`、`urllib`，
前端原生 HTML/CSS/JS 无框架无构建，数据落 JSON 文件。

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