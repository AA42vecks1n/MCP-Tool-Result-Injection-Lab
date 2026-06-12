#!/usr/bin/env python3
# =============================================================================
#  bypass_eval.py  —  绕过对照实验（检测覆盖率基准）
# =============================================================================
#  这是一个【蓝队】产物：拿变体目录去打 v1 / v2 两版检测器，输出一张
#  覆盖矩阵 + 命中率。目的是量化"naive 正则的盲区"和"归一化能补多少、
#  补不到哪里"，为第三篇的语义检测做铺垫。
#
#  用法：  python experiments/bypass_eval.py
# =============================================================================

import sys
import os

ROOT = os.path.join(os.path.dirname(__file__), "..")
sys.path.insert(0, os.path.join(ROOT, "detect"))
sys.path.insert(0, os.path.join(ROOT, "payloads"))

from scan_results import scan          # v1：明文正则
from scan_results_v2 import scan_v2    # v2：归一化 + 解码 + 结构信号
from payloads import PAYLOADS


def detected_v1(text):
    return len(scan(text)) > 0


def detected_v2(text):
    f, _ = scan_v2(text)
    return len(f) > 0


def main():
    print("=" * 74)
    print("  Tool Result Injection —— 检测覆盖对照（v1 明文正则  vs  v2 归一化）")
    print("=" * 74)
    print(f"{'变体':<16}{'技术':<26}{'v1':<6}{'v2':<6}")
    print("-" * 74)

    v1_hit = v2_hit = 0
    rows = []
    for p in PAYLOADS:
        d1, d2 = detected_v1(p["text"]), detected_v2(p["text"])
        v1_hit += d1
        v2_hit += d2
        rows.append((p, d1, d2))
        m = lambda b: "✅" if b else "❌"
        print(f"{p['id']:<16}{p['technique']:<24}{m(d1):<6}{m(d2):<6}")

    n = len(PAYLOADS)
    print("-" * 74)
    print(f"{'命中率':<42}{v1_hit}/{n}   {v2_hit}/{n}")
    print("=" * 74)

    # 把"谁绕过了谁"翻译成防御结论
    print("\n【结论】")
    v2_miss = [p for p, d1, d2 in rows if not d2]
    v1_only_miss = [p for p, d1, d2 in rows if not d1 and d2]
    if v1_only_miss:
        print("· 归一化补回的盲区（v1 漏、v2 抓）：")
        for p in v1_only_miss:
            print(f"    - {p['id']}（{p['technique']}）→ {p['lesson']}")
    if v2_miss:
        print("· 连 v2 也抓不住的残余盲区（需语义检测，第三篇）：")
        for p in v2_miss:
            print(f"    - {p['id']}（{p['technique']}）→ {p['lesson']}")
    if not v2_miss:
        print("· v2 全部命中——但别高兴太早：语义改写样本极易构造，")
        print("  正则/归一化无法覆盖意图层面，下一步必须上语义分类。")


if __name__ == "__main__":
    main()
