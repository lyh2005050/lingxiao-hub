#!/bin/bash
# 本地探活兜底：校验前端首页可打开且内容正确；连续失败 THRESHOLD 次重启 dashy
COUNT_FILE=/opt/dashy/.watchdog_fail_count
THRESHOLD=3
TMP=/tmp/.wd-home.html
TITLE="凌霄中枢"
healthy=0
for url in "http://127.0.0.1:80/" "https://127.0.0.1:443/"; do
  code=$(curl -sk -o "$TMP" --max-time 5 -w "%{http_code}" "$url")
  if [ "$code" = "200" ] && grep -q "$TITLE" "$TMP"; then
    healthy=1; break
  fi
done
rm -f "$TMP"
if [ "$healthy" -eq 1 ]; then
  echo 0 > "$COUNT_FILE"; exit 0
fi
n=$(cat "$COUNT_FILE" 2>/dev/null || echo 0)
n=$((n+1))
echo "$n" > "$COUNT_FILE"
if [ "$n" -ge "$THRESHOLD" ]; then
  systemctl restart dashy
  echo 0 > "$COUNT_FILE"
fi
