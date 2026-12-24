#!/bin/bash
# 凌霄中枢 · 应用层看门狗：分钟级探活后端，连续失败达阈值自动拉起 dashy 并推送告警
# 调度：crontab 每分钟执行；事件与状态留存到 watchdog-check.log
set -u

DIR=/opt/dashy
COUNT_FILE="$DIR/.watchdog_fail_count"
LOG="$DIR/watchdog-check.log"
ENV_FILE="$DIR/.env"
THRESHOLD=3
PORT=8090
URL="http://127.0.0.1:${PORT}/"
SITE_NAME="凌霄中枢"
TMP=/tmp/.wd-home.html

SC_KEY=""
[ -f "$ENV_FILE" ] && SC_KEY=$(grep -E '^SERVERCHAN_SENDKEY=' "$ENV_FILE" | head -1 | cut -d= -f2- | tr -d "\"'")

log() { echo "[$(date '+%F %T %Z')] $*" >> "$LOG"; }

notify_sc() {
  # $1 标题 $2 正文；key 为空或请求失败均静默，不中断巡检主流程
  [ -z "${SC_KEY:-}" ] && return 0
  local title="$1" desp="$2"
  desp=$(printf '%b' "$2")
  curl -s -o /dev/null --max-time 10 \
    --data-urlencode "title=${title}" \
    --data-urlencode "desp=${desp}" \
    "https://sctapi.ftqq.com/${SC_KEY}.send" || true
}

code=$(curl -sk -o "$TMP" --max-time 5 -w '%{http_code}' "$URL")
body_hit=0
grep -q "$SITE_NAME" "$TMP" 2>/dev/null && body_hit=1
ok=0
if [ "$code" = "200" ] && [ "$body_hit" = "1" ]; then
  ok=1
fi

if [ "$ok" -eq 1 ]; then
  n=$(cat "$COUNT_FILE" 2>/dev/null || echo 0)
  [ "$n" != "0" ] && log "后端已恢复（此前连续失败 ${n} 次）"
  echo 0 > "$COUNT_FILE"
  rm -f "$TMP"
  exit 0
fi

if [ "$code" != "200" ]; then reason="HTTP ${code}"
elif [ "$body_hit" = "0" ]; then reason="标题未命中「${SITE_NAME}」"
else reason="unknown"; fi

n=$(cat "$COUNT_FILE" 2>/dev/null || echo 0)
n=$((n+1))
echo "$n" > "$COUNT_FILE"
log "探活失败 #${n}/${THRESHOLD}（${reason}）"
rm -f "$TMP"

if [ "$n" -ge "$THRESHOLD" ]; then
  log "达到阈值，留存当前服务状态与近期日志后重启 dashy"
  systemctl status dashy --no-pager -l >> "$LOG" 2>&1 || true
  journalctl -u dashy --no-pager -n 20 >> "$LOG" 2>&1 || true
  systemctl restart dashy
  sleep 3
  rc=$(curl -s -o /dev/null -w '%{http_code}' --max-time 5 "$URL" || echo 000)
  log "重启后后端返回 ${rc}"
  notify_sc "【看门狗】dashy 已自动重启" \
    "主机: $(hostname)\n时间: $(date '+%F %T %Z')\n重启前探活 HTTP ${code}，连续失败 ${n} 次\n重启后返回 ${rc}"
  echo 0 > "$COUNT_FILE"
fi
