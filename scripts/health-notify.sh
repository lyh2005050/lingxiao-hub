#!/bin/bash
# 凌霄中枢 · 每日健康检查，异常才发邮件并推送 Server酱；--test 强制发一封
ADDR="3812364044@qq.com"
HOST=$(hostname)
PROBLEMS=""
add() { PROBLEMS="${PROBLEMS}• $1\n"; }

# 读取 .env 中的 Server酱 SendKey（未配置则跳过微信推送，不影响邮件）
ENV_FILE="/opt/dashy/.env"
SC_KEY=""
[ -f "$ENV_FILE" ] && SC_KEY=$(grep -E '^SERVERCHAN_SENDKEY=' "$ENV_FILE" | head -1 | cut -d= -f2- | tr -d "\"'")

notify_sc() {
  # $1 标题 $2 正文；key 为空或请求失败均静默，不中断巡检主流程
  [ -z "$SC_KEY" ] && return 0
  local title="$1" desp
  desp=$(printf '%b' "$2")
  curl -s -o /dev/null --max-time 10 \
    --data-urlencode "title=${title}" \
    --data-urlencode "desp=${desp}" \
    "https://sctapi.ftqq.com/${SC_KEY}.send" || true
}

# 1) 服务存活（主用 Web 为 openresty；旧 nginx 仅作回滚兜底，不纳入监控）
for s in dashy openresty cron gatus; do
  systemctl is-active --quiet "$s" || add "服务 $s 未运行（$(systemctl is-active "$s" 2>/dev/null)）"
done

# 2) 磁盘（解析失败兜底为 0，避免空值参与数值比较报错）
DISK=$(df -P / | awk 'NR==2{print $5}' | tr -d '%')
DISK=${DISK:-0}
[ "$DISK" -ge 85 ] 2>/dev/null && add "磁盘使用 ${DISK}%（阈值 85%）"

# 3) 可用内存（MB）
MEMFREE=$(awk '/MemAvailable/{printf "%d", $2/1024}' /proc/meminfo)
MEMFREE=${MEMFREE:-0}
[ "$MEMFREE" -lt 150 ] 2>/dev/null && add "可用内存仅 ${MEMFREE}MB"

# 4) 站点自检
CODE=$(curl -s -o /dev/null -w '%{http_code}' --max-time 10 http://127.0.0.1:8090/ || echo 000)
CODE=${CODE:-000}
[ "$CODE" != "200" ] && add "后端首页返回 $CODE"

# 5) 证书剩余天数（解析失败不报整数比较错误）
DAYS=""
for CERT in /opt/tls-629/fullchain.pem; do
  if [ -f "$CERT" ]; then
    END=$(openssl x509 -in "$CERT" -noout -enddate 2>/dev/null | cut -d= -f2)
    if [ -n "$END" ]; then
      DAYS=$(( ( $(date -d "$END" +%s) - $(date +%s) ) / 86400 ))
      [ "$DAYS" -lt 14 ] 2>/dev/null && add "证书仅剩 ${DAYS} 天（$END）"
    else
      add "证书无法读取有效期：$CERT"
    fi
  else
    add "证书文件缺失：$CERT"
  fi
done

# 6) acme.sh 续期任务是否还在（root 个人 crontab 与系统级 /etc/cron.d 都查）
if ! { crontab -l 2>/dev/null | grep -q "acme.sh --cron"; grep -rqs "acme.sh --cron" /etc/cron.d/ /var/spool/cron/crontabs/ 2>/dev/null; }; then
  add "acme.sh 续期 cron 不见了"
fi

if [ "$1" = "--test" ]; then
  STATUS="【测试】这是一封手动触发的健康检查邮件"
  BODY="主机: $HOST\n时间: $(date '+%F %T %Z')\n\n检查结果: 全部正常\n\n磁盘 ${DISK}% · 可用内存 ${MEMFREE}MB · 首页 $CODE · 证书剩 ${DAYS:-?} 天"
elif [ -n "$PROBLEMS" ]; then
  STATUS="【异常】凌霄中枢健康检查发现问题"
  BODY="主机: $HOST\n时间: $(date '+%F %T %Z')\n\n$PROBLEMS"
else
  exit 0
fi

printf "To: %s\nFrom: %s\nSubject: %s\nContent-Type: text/plain; charset=utf-8\n\n%b\n\n--- 凌霄中枢自动巡检\n" \
  "$ADDR" "$ADDR" "$STATUS" "$BODY" | /usr/sbin/sendmail -t

# 邮件投递后并行推送 Server酱（key 未配置时本函数直接跳过）
notify_sc "$STATUS" "$BODY"
