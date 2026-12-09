#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""softdog 用户态喂狗守护：周期写 /dev/watchdog 喂狗；超时未喂由内核重启。"""
import os
import time

WD = "/dev/watchdog"
INTERVAL = 15  # 秒，远小于 60s 超时

fd = os.open(WD, os.O_WRONLY)
while True:
    os.write(fd, b"\1")
    time.sleep(INTERVAL)
