#!/usr/bin/env python3
"""根据站点内部路由重新生成 sitemap.xml。

与 serve.py 中 IN_URLS 的相对路径保持同步；
路由有增减时，运行本脚本即可更新 sitemap，由「自动提 PR」工作流检测变更并提 PR。
"""
import pathlib

SITE = "https://629.pw0769.site"
# (相对路径, 优先级)
ROUTES = [
    ("/", 1.0),
    ("/about", 0.6),
    ("/music", 0.6),
    ("/list", 0.5),
    ("/tracks", 0.5),
    ("/jamendo", 0.5),
]

lines = [
    '<?xml version="1.0" encoding="UTF-8"?>',
    '<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">',
]
for path, prio in ROUTES:
    lines.append("  <url>")
    lines.append(f"    <loc>{SITE}{path}</loc>")
    lines.append(f"    <priority>{prio}</priority>")
    lines.append("  </url>")
lines.append("</urlset>")

pathlib.Path("sitemap.xml").write_text("\n".join(lines) + "\n", encoding="utf-8")
print(f"sitemap.xml 已生成，共 {len(ROUTES)} 条 URL")
