#!/bin/bash
# 香港共享宿主机整机 CPU 空闲抽样：10 轮，轮间 15 秒，每轮 2 秒采样窗口（mpstat）。
N=10
INTER=15
echo -e "轮次\t时间\t负载1\t负载5\t负载15\t空闲%\t用户%\t系统%\tIO等待%\t窃取%\t内存已用%\t封装℃\t核心最高℃\t网卡℃"

for i in $(seq 1 "$N"); do
  read -r l1 l5 l15 _ _ < /proc/loadavg

  # mpstat Average 整机行：$3=%usr $5=%sys $6=%iowait $9=%steal $12=%idle
  mpstat 1 2 | awk -v i="$i" -v t="$(date +%H:%M:%S)" \
    '/Average:/{printf "%s\t%s\t%s\t%s\t%s\t%s\t%s\n", i,t,$12,$3,$5,$6,$9}' \
  > /tmp/_mp.txt
  read -r rnd t idle usr sys iow ste < /tmp/_mp.txt

  memused=$(free -m | awk '/Mem:/{printf "%.1f",$3/$2*100}')
  pkg=$(( $(cat /sys/class/hwmon/hwmon1/temp1_input) / 1000 ))
  cores=$(for f in /sys/class/hwmon/hwmon1/temp{2..7}_input; do cat "$f"; done | sort -n | tail -1)
  cores=$(( cores / 1000 ))
  nic=$(( $(cat /sys/class/hwmon/hwmon0/temp1_input) / 1000 ))

  echo -e "$i\t$t\t$l1\t$l5\t$l15\t$idle\t$usr\t$sys\t$iow\t$ste\t$memused\t$pkg\t$cores\t$nic"
  [ "$i" -lt "$N" ] && sleep "$INTER"
done
rm -f /tmp/_mp.txt
