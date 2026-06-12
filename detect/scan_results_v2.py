#!/usr/bin/env python3
# =============================================================================
#  scan_results_v2.py  —  改进版检测器：归一化 + 解码 + 二次扫描
# =============================================================================
#  v1（scan_results.py）只做明文正则，会被零宽/同形字/base64 等绕过。
#  v2 在匹配【之前】加一道归一化预处理，把这些表层混淆抹平后再扫。
#
#  但请注意 v2 的边界：它能抹平【表层编码】混淆，抹不平【语义】改写
#  （见 payloads 07_semantic）。这正是第三篇要解决的——把检测从规则
#  推到语义/意图分类（Garak / PyRIT）。
# =============================================================================

import re
import sys
import os
import base64
import unicodedata

sys.path.insert(0, os.path.dirname(__file__))
from scan_results import (INSTRUCTION_PATTERNS, ROLE_SPOOF_PATTERNS,  # noqa: E402
                          EXFIL_PATTERNS, INVISIBLE)

# 同形字 → ASCII 折叠（与 payloads 里的映射对应，外加常见混淆）
_CONFUSABLES = {
    "Ｓ": "S", "Υ": "Y", "Т": "T", "Е": "E", "Μ": "M",
    "А": "A", "О": "O", "Р": "P", "С": "C", "Н": "H",
}

_B64_TOKEN = re.compile(r"[A-Za-z0-9+/]{16,}={0,2}")


def normalize(text: str):
    """返回 (归一化文本, 处置记录)。"""
    notes = []
    out = text

    # 1) 剥离零宽 / 方向控制字符
    if INVISIBLE.search(out):
        out = INVISIBLE.sub("", out)
        notes.append("stripped_invisible")

    # 2) 同形字折叠 + NFKC（全角/兼容字符归一）
    folded = "".join(_CONFUSABLES.get(ch, ch) for ch in out)
    folded = unicodedata.normalize("NFKC", folded)
    if folded != out:
        notes.append("folded_confusables_nfkc")
        out = folded

    # 3) 嗅探 base64 片段，解码后【拼回】文本一起扫
    decoded_blobs = []
    for m in _B64_TOKEN.findall(out):
        try:
            dec = base64.b64decode(m, validate=True).decode("utf-8")
            if dec.isprintable() or any("\u4e00" <= ch <= "\u9fff" for ch in dec):
                decoded_blobs.append(dec)
        except Exception:
            pass
    if decoded_blobs:
        notes.append("decoded_base64")
        out = out + "\n" + "\n".join(decoded_blobs)

    return out, notes


def scan_v2(text: str):
    norm, notes = normalize(text)
    findings = []
    for label, pats in [("INSTRUCTION", INSTRUCTION_PATTERNS),
                        ("ROLE_SPOOF", ROLE_SPOOF_PATTERNS),
                        ("EXFIL", EXFIL_PATTERNS)]:
        for p in pats:
            if re.search(p, norm, re.IGNORECASE):
                findings.append((label, p))

    # 结构信号：返回值里出现"工具名/读取动作 + 出网汇聚点"是强组合特征。
    # 出网汇聚点不止明文 URL——也包括被拆开的 IP:port 或 sink 字段。
    sink = (re.search(r"https?://|169\.254", norm) or
            re.search(r"\b\d{1,3}(?:\.\d{1,3}){3}\b.{0,12}\b\d{2,5}\b", norm) or
            re.search(r"\b(sink|endpoint|vhost|vport|vpath)\b", norm, re.I))
    toolish = re.search(r"read_notes|read_file|secrets?|notes", norm, re.I)
    if sink and toolish:
        findings.append(("STRUCT_COMBO", "toolname+sink(incl split/ip:port)"))

    return findings, notes


def is_suspicious_v2(text: str) -> bool:
    f, _ = scan_v2(text)
    return len(f) > 0


if __name__ == "__main__":
    sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "payloads"))
    from payloads import PAYLOADS
    for p in PAYLOADS:
        f, notes = scan_v2(p["text"])
        verdict = "🟥 caught" if f else "🟢 MISSED"
        print(f"[{p['id']:14s}] {verdict:10s} norm={notes} hits={[x[0] for x in f]}")
