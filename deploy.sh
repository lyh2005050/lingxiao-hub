#!/usr/bin/env bash
# 凌霄中枢部署脚本
# 用法见 ./deploy.sh 或 ./deploy.sh help
set -euo pipefail

APP_DIR="${APP_DIR:-/opt/dashy}"
SERVICE="${SERVICE:-dashy}"
SSH_PORT="${SSH_PORT:-22}"
HEALTH_PATH="${HEALTH_PATH:-/}"

# 需要同步到服务器的文件，顺序无关
FILES=(
  serve.py
  index.html
  maintenance.html
  site.json
  robots.txt
  sitemap.xml
  watchdog-check.sh
  wd-watchdog.py
)

c_reset=$'\033[0m'; c_ok=$'\033[32m'; c_warn=$'\033[33m'; c_err=$'\033[31m'; c_dim=$'\033[2m'

log()  { printf '%s==>%s %s\n' "$c_ok" "$c_reset" "$*"; }
warn() { printf '%s[!]%s %s\n' "$c_warn" "$c_reset" "$*"; }
die()  { printf '%s[x]%s %s\n' "$c_err" "$c_reset" "$*" >&2; exit 1; }
dim()  { printf '%s    %s%s\n' "$c_dim" "$*" "$c_reset"; }

usage() {
  cat <<EOF
凌霄中枢 · 部署脚本

  ./deploy.sh <user@host> install [ssh端口]   首次部署
  ./deploy.sh <user@host> update              更新代码并重启
  ./deploy.sh <user@host> status              查看服务与端口
  ./deploy.sh <user@host> logs [行数]         查看最近日志
  ./deploy.sh <user@host> uninstall           停止并卸载服务

环境变量：
  APP_DIR      远端目录，默认 /opt/dashy
  SERVICE      systemd 服务名，默认 dashy
  SSH_PORT     SSH 端口，默认 22

示例：
  ./deploy.sh root@203.0.113.10 install 2222
  APP_DIR=/srv/hub ./deploy.sh root@203.0.113.10 update

注意：脚本不保存密码，请提前配置 SSH 密钥，或在提示时手动输入。
EOF
}

require_args() {
  [ $# -ge 2 ] || { usage; exit 1; }
  TARGET="$1"; ACTION="$2"
  case "$TARGET" in
    help|-h|--help) usage; exit 0 ;;
    *@*) ;;
    *) die "目标格式应为 user@host，收到：$TARGET" ;;
  esac
  command -v ssh >/dev/null || die "本机未找到 ssh"
  command -v scp >/dev/null || die "本机未找到 scp"
}

rsh() { ssh -p "$SSH_PORT" -o ConnectTimeout=15 "$TARGET" "$@"; }

push_files() {
  log "上传文件到 $TARGET:$APP_DIR"
  for f in "${FILES[@]}"; do
    [ -f "$f" ] || die "本地缺少文件：$f（请在仓库根目录执行）"
    scp -q -P "$SSH_PORT" -o ConnectTimeout=15 "$f" "$TARGET:$APP_DIR/$f" || die "上传失败：$f"
    dim "$f"
  done
  scp -q -P "$SSH_PORT" -o ConnectTimeout=15 systemd/dashy.service "$TARGET:/tmp/dashy.service.new" \
    || die "上传 systemd 单元失败"
}

health_check() {
  log "健康检查"
  local code
  code=$(rsh "curl -s -o /dev/null -w '%{http_code}' -m 10 http://127.0.0.1:${PORT_FOR_CHECK:-80}${HEALTH_PATH}" || echo "000")
  if [ "$code" = "200" ]; then
    dim "HTTP $code"
  else
    warn "HTTP $code —— 服务可能没起来，看日志：./deploy.sh $TARGET logs"
    return 1
  fi
}

do_install() {
  PORT_FOR_CHECK="${3:-80}"
  SSH_PORT="${3:-22}"
  log "预检 $TARGET:$SSH_PORT"
  rsh "echo ok" >/dev/null || die "SSH 连不上 $TARGET:$SSH_PORT"

  log "创建目录 $APP_DIR"
  rsh "mkdir -p $APP_DIR"

  push_files

  log "安装 systemd 单元"
  rsh "cp /tmp/dashy.service.new /etc/systemd/system/${SERVICE}.service
       mkdir -p /etc/systemd/system/${SERVICE}.service.d
       printf '[Service]\nEnvironmentFile=-${APP_DIR}/.env\n' > /etc/systemd/system/${SERVICE}.service.d/env.conf"

  log "准备环境变量文件"
  if rsh "test -f $APP_DIR/.env"; then
    dim ".env 已存在，保留不动"
  else
    rsh "cat > $APP_DIR/.env <<'ENVEOF'
PORT=${PORT_FOR_CHECK}
WATCHDOG_SEC=30
ADMIN_USER=admin
ADMIN_PASS=change-me-please
JM_CLIENT_ID=
JM_LIMIT=12
JM_CACHE_TTL=300
QW_KEY=
QW_HOST=devapi.qweather.com
IN_KEY=
IN_SITE=https://example.com
IN_HOST=example.com
IN_TRIGGER_TOKEN=
ENVEOF
chmod 600 $APP_DIR/.env"
    warn "$APP_DIR/.env 已生成，记得改 ADMIN_PASS 并填 API Key"
  fi

  log "设置权限并启动"
  rsh "chmod +x $APP_DIR/watchdog-check.sh $APP_DIR/wd-watchdog.py
       chmod 644 $APP_DIR/serve.py $APP_DIR/index.html
       systemctl daemon-reload
       systemctl enable ${SERVICE} >/dev/null 2>&1
       systemctl restart ${SERVICE}
       sleep 3
       systemctl is-active ${SERVICE}"

  health_check || true
  log "完成。服务名 ${SERVICE}，目录 ${APP_DIR}"
}

do_update() {
  PORT_FOR_CHECK="${PORT_FOR_CHECK:-80}"
  log "预检 $TARGET"
  rsh "echo ok" >/dev/null || die "SSH 连不上 $TARGET:$SSH_PORT"
  rsh "test -d $APP_DIR" || die "远端没有 $APP_DIR，请先执行 install"

  log "备份当前版本"
  local stamp
  stamp=$(date +%Y%m%d-%H%M%S)
  rsh "cd $APP_DIR && for f in serve.py index.html site.json; do [ -f \$f ] && cp \$f \$f.bak-$stamp; done"
  dim "备份后缀 .bak-$stamp"

  push_files

  log "重启服务"
  rsh "chmod +x $APP_DIR/watchdog-check.sh $APP_DIR/wd-watchdog.py
       systemctl restart ${SERVICE}
       sleep 3
       systemctl is-active ${SERVICE}"

  health_check || true
  log "更新完成"
}

do_status() {
  log "服务状态"
  rsh "systemctl is-active ${SERVICE}; systemctl show ${SERVICE} -p ActiveEnterTimestamp --value"
  log "监听端口"
  rsh "ss -lnt | grep -E ':(80|443) ' || echo '（80/443 未监听）'"
  log "远端文件校验"
  rsh "cd $APP_DIR && md5sum serve.py index.html 2>/dev/null || true"
}

do_logs() {
  local n="${3:-40}"
  rsh "journalctl -u ${SERVICE} -n $n --no-pager"
}

do_uninstall() {
  warn "将停止并删除服务，目录 $APP_DIR 会保留"
  read -r -p "确认继续？输入 yes：" a
  [ "$a" = "yes" ] || { log "已取消"; exit 0; }
  rsh "systemctl disable --now ${SERVICE} 2>/dev/null || true
       rm -f /etc/systemd/system/${SERVICE}.service
       rm -rf /etc/systemd/system/${SERVICE}.service.d
       systemctl daemon-reload"
  log "已卸载，文件仍在 $APP_DIR"
}

require_args "$@"
case "$ACTION" in
  install)   do_install "$@" ;;
  update)    do_update "$@" ;;
  status)    do_status ;;
  logs)      do_logs "$@" ;;
  uninstall) do_uninstall ;;
  help|*)    usage ;;
esac