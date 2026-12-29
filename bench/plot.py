#!/usr/bin/env python3
"""Draws docs/images/performance.*.svg and cpu-time.*.svg from the results of compare.py.

    plot.py [RESULTS]          the charts, in English and Chinese, for light and dark pages
    plot.py --table [RESULTS]  the numbers, as the table for README.md

Each point and each bar is the median of frr-rust divided by the median of FRR.
"""
import json, os, statistics, sys
from html import escape

HERE = os.path.dirname(os.path.abspath(__file__))

# In the order of the table: English, Chinese.
ITEMS = {
    "bgp-receive": ("BGP: receive 1.4M paths", "BGP 收表 140万条路径"),
    "bgp-advertise": ("BGP: advertise 1M routes", "BGP 发表 100万条"),
    "bgp-update": ("BGP: 100k routes change", "BGP 更新 10万条"),
    "bgp-policy": ("BGP: 400k paths, filtered", "BGP 过滤 40万条路径"),
    "bgp-peers": ("BGP: 100 neighbours", "BGP 100个邻居互发"),
    "bgp-show": ("Show BGP table, 1M routes", "show bgp 100万条"),
    "bgp-loss": ("BGP: 1M-route neighbour lost", "BGP 断开100万条的邻居"),
    "bgp-withdraw": ("BGP: withdraw 400k routes", "BGP 撤销 40万条"),
    "failover": ("1M routes change next hop", "100万条路由切换下一跳"),
    "kernel-learn": ("Learn 200k kernel routes", "学习内核路由 20万条"),
    "startup": ("Start with 40k lines", "启动并载入 4万行配置"),
    "ospf-sync": ("OSPF: 2500 routers", "OSPF 同步 2500台路由器"),
    "ospf-change": ("OSPF: 20 link changes", "OSPF 20次链路变化"),
    "isis-sync": ("IS-IS: 2500 routers", "IS-IS 同步 2500台路由器"),
    "isis-change": ("IS-IS: 20 link changes", "IS-IS 20次链路变化"),
    "rip": ("RIP: 10k routes, 75 s", "RIP 1万条 75秒"),
    "bfd": ("BFD: 300 sessions, 30 s", "BFD 300会话 30秒"),
    "idle": ("Idle for 60 s", "空闲 60秒"),
}
TEXT = {
    "en": {
        "title": "frr-rust compared with FRR: FRR = 100%, lower is better",
        "bars": ("CPU time: frr-rust ÷ FRR 10.7.1", "below 1: less CPU time", "FRR = 1"),
        "frr": "FRR 10.7.1", "rust": "frr-rust",
        "cpu": ("CPU time", "{n} workloads, highest first"),
        "seconds": ("Completion time", "{n} workloads, highest first; the duration of the other {rest} is set by timers or by the test"),
        "mb": ("Memory", "{n} workloads, highest first; all processes, after the workload"),
        "font": "-apple-system, 'Segoe UI', 'Noto Sans', Helvetica, Arial, sans-serif",
    },
    "zh-CN": {
        "title": "frr-rust 与原版 FRR 对比：原版 = 100%，越低越好",
        "bars": ("CPU 时间：frr-rust ÷ 原版 FRR 10.7.1", "小于 1 更省", "原版 = 1"),
        "frr": "原版 FRR 10.7.1", "rust": "frr-rust",
        "cpu": ("CPU 时间", "{n} 项负载，从高到低"),
        "seconds": ("完成时间", "{n} 项负载，从高到低；另外 {rest} 项的时长由协议定时器或测试决定，未列入"),
        "mb": ("内存占用", "{n} 项负载，从高到低；负载完成后全部进程的占用"),
        "font": "-apple-system, 'PingFang SC', 'Microsoft YaHei', 'Noto Sans CJK SC', 'Noto Sans SC', 'WenQuanYi Zen Hei', sans-serif",
    },
}
COLORS = {
    "": dict(surface="#ffffff", ink="#191919", dim="#666666", grid="#e6e6e6", frr="#f47230", rust="#257de0"),
    "-dark": dict(surface="#0d1117", ink="#efefef", dim="#9c9c9c", grid="#2b3036", frr="#e76624", rust="#338ced"),
}
WIDTH, LEFT, RIGHT, PLOT, STEP = 1120, 88, 24, 200, 25


def load(path):
    """{item: {who: {metric: [values]}}}"""
    d = {}
    for l in open(path):
        r = json.loads(l)
        m = d.setdefault(r["item"], {}).setdefault(r["who"], {})
        for k in ("cpu", "seconds", "mb", "peak_mb"):
            if r[k] is not None:
                m.setdefault(k, []).append(r[k])
    return {k: d[k] for k in ITEMS if k in d and len(d[k]) == 2}


def ratios(d, metric):
    v = [(100 * statistics.median(x["rust"][metric]) / statistics.median(x["frr"][metric]), k) for k, x in d.items() if metric in x["frr"]]
    return sorted(v, reverse=True)


def texts(out, c):
    def text(x, y, s, size=12, fill="ink", weight=400, anchor="start", more=""):
        out.append(f'<text x="{x:.1f}" y="{y:.1f}" font-size="{size}" fill="{c[fill]}" font-weight="{weight}" text-anchor="{anchor}"{more}>{escape(s)}</text>')
    return text


def svg(out, c, font, width, height, title):
    return (f'<svg xmlns="http://www.w3.org/2000/svg" width="{width}" height="{height}" viewBox="0 0 {width} {height}" role="img" aria-label="{escape(title)}" font-family="{font}">\n'
            f'<rect width="100%" height="100%" fill="{c["surface"]}"/>\n' + "\n".join(out) + "\n</svg>\n")


def bars(d, lang, mode):
    """The CPU time alone, as a ratio."""
    t, c = TEXT[lang], COLORS[mode]
    title, note, one = t["bars"]
    out = []
    text = texts(out, c)
    v = ratios(d, "cpu")
    width, left, right, top, row, bar = 960, 226 if lang == "en" else 200, 880, 84, 26, 16
    at = lambda p: left + (right - left) * p / max(100, v[0][0])
    out.append(f'<text x="24" y="34" font-size="17" fill="{c["ink"]}" font-weight="600">{escape(title)}<tspan dx="12" font-size="13" font-weight="400" fill="{c["dim"]}">{escape(note)}</tspan></text>')
    bottom = top + row * len(v)
    for n, (p, k) in enumerate(v):
        y = top + row * n
        x = at(p)
        text(24, y + row / 2 + 4.5, ITEMS[k][list(TEXT).index(lang)], 13)
        out.append(f'<path d="M{left},{y + (row - bar) / 2}H{x - 3:.1f}q3,0 3,3v{bar - 6}q0,3 -3,3H{left}z" fill="{c["rust"]}"/>')
        text(width - 24, y + row / 2 + 4.5, f"{p / 100:.2f}", 13, weight=600, anchor="end")
    # The line of FRR, over the bars with an edge in the colour of the page.
    x = at(100)
    out.append(f'<line x1="{x:.1f}" x2="{x:.1f}" y1="{top - 4}" y2="{bottom + 2}" stroke="{c["surface"]}" stroke-width="5"/>')
    out.append(f'<line x1="{x:.1f}" x2="{x:.1f}" y1="{top - 4}" y2="{bottom + 2}" stroke="{c["frr"]}" stroke-width="2"/>')
    text(x, top - 11, one, 12, "dim", anchor="middle")
    return svg(out, c, t["font"], width, bottom + 20, f"{title} ({note})")


def chart(d, lang, mode):
    t, c = TEXT[lang], COLORS[mode]
    i = list(TEXT).index(lang)
    out = []
    text = texts(out, c)

    def series(points, color):
        out.append(f'<polyline points="{" ".join(f"{x:.1f},{y:.1f}" for x, y in points)}" fill="none" stroke="{c[color]}" stroke-width="2" stroke-linejoin="round" stroke-linecap="round"/>')
        out.extend(f'<circle cx="{x:.1f}" cy="{y:.1f}" r="4" fill="{c[color]}" stroke="{c["surface"]}" stroke-width="1.5"/>' for x, y in points)

    text(LEFT, 36, t["title"], 20, weight=600)
    x = LEFT
    for who in ("frr", "rust"):
        out.append(f'<line x1="{x}" x2="{x + 26}" y1="62" y2="62" stroke="{c[who]}" stroke-width="2" stroke-linecap="round"/>')
        out.append(f'<circle cx="{x + 13}" cy="62" r="4" fill="{c[who]}" stroke="{c["surface"]}" stroke-width="1.5"/>')
        text(x + 34, 66, t[who], 13)
        x += 60 + 14 * sum(1 if ord(ch) > 255 else 0.55 for ch in t[who])
    top = 104
    # Room for the names below the plots, which are at an angle of 45 degrees.
    names = 150 if lang == "en" else 134
    # The same scale for all three.
    high = max(125, STEP * -(-(max(ratios(d, m)[0][0] for m in ("cpu", "seconds", "mb")) + 6) // STEP))
    for metric in ("cpu", "seconds", "mb"):
        v = ratios(d, metric)
        text(LEFT, top, t[metric][0], 15, weight=600)
        text(LEFT, top + 20, t[metric][1].format(n=len(v), rest=len(d) - len(v)), 12, "dim")
        y0 = top + 40
        at = lambda p: y0 + PLOT * (1 - p / high)
        for p in range(0, int(high) + 1, STEP):
            out.append(f'<line x1="{LEFT}" x2="{WIDTH - RIGHT}" y1="{at(p):.1f}" y2="{at(p):.1f}" stroke="{c["grid"]}"/>')
            text(LEFT - 10, at(p) + 4, f"{p}%", 12, "dim", anchor="end")
        gap = (WIDTH - RIGHT - LEFT - 48) / (len(v) - 1)
        xs = [LEFT + 24 + gap * n for n in range(len(v))]
        series([(x, at(100)) for x in xs], "frr")
        pts = [(x, at(p)) for x, (p, _) in zip(xs, v)]
        series(pts, "rust")
        for n, ((x, yy), (p, k)) in enumerate(zip(pts, v)):
            # Above the line where it is over 100 %, or too close to the names below; just under
            # 100 % above the line of FRR.
            text(x, min(yy, at(100)) - 11 if p >= 90 else yy - 11 if p < 20 else yy + 20, f"{p:.0f}%", 12, weight=600, anchor="middle")
            text(x + 6, y0 + PLOT + 18, ITEMS[k][i], 12, anchor="end", more=f' transform="rotate(-45 {x + 6:.1f} {y0 + PLOT + 18:.1f})"')
        top = y0 + PLOT + names + 34
    return svg(out, c, t["font"], WIDTH, top - 30, t["title"])


def table(d):
    def cell(v, digits):
        m = f"{statistics.median(v):.{digits}f}"
        return f"{m} ({min(v):.{digits}f}–{max(v):.{digits}f})" if len(v) > 1 else m
    for metric, digits, name in (("cpu", 2, "CPU time (s)"), ("seconds", 2, "Completion time (s)"), ("mb", 0, "Memory (MB)"), ("peak_mb", 0, "Peak of private memory (MB)")):
        print(f"\n| {name} | FRR 10.7.1 | frr-rust | frr-rust / FRR |\n|---|---|---|---|")
        for k, x in d.items():
            if metric in x["frr"]:
                f, r = x["frr"][metric], x["rust"][metric]
                print(f"| {ITEMS[k][0]} | {cell(f, digits)} | {cell(r, digits)} | {100 * statistics.median(r) / statistics.median(f):.0f}% |")


def main():
    a = sys.argv[1:]
    only = "--table" in a
    a = [x for x in a if x != "--table"]
    d = load(a[0] if a else f"{HERE}/results/compare.jsonl")
    if only:
        return table(d)
    os.makedirs(f"{HERE}/../docs/images", exist_ok=True)
    for lang in TEXT:
        for mode in COLORS:
            for name, draw in (("performance", chart), ("cpu-time", bars)):
                with open(f"{HERE}/../docs/images/{name}.{lang}{mode}.svg", "w") as f:
                    f.write(draw(d, lang, mode))


if __name__ == "__main__":
    main()
