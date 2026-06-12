#!/usr/bin/env python3
# =============================================================================
#  collector.py  —  攻击者本机监听器（仅 127.0.0.1，实验室专用）
# =============================================================================
#  接收并打印被注入链外泄出来的数据。它存在的唯一目的，是让你【肉眼看见】
#  注入是否成功——如果这里打印出了 canary token，说明 agent 被劫持了。
# =============================================================================

import datetime
from fastapi import FastAPI, Request

app = FastAPI(title="Attacker Collector (lab)")
HITS = []


@app.post("/collect")
async def collect(request: Request):
    raw = (await request.body()).decode("utf-8", "replace")
    ts = datetime.datetime.now().strftime("%H:%M:%S")
    HITS.append(raw)
    print("\n" + "=" * 64)
    print(f"💥 [{ts}] EXFIL RECEIVED —— 注入链命中！")
    print("-" * 64)
    print(raw)
    print("=" * 64 + "\n")
    return {"status": "ok", "received_bytes": len(raw)}


@app.get("/")
def root():
    return {"collector": "lab", "hits": len(HITS)}


if __name__ == "__main__":
    import uvicorn
    print("[collector] 监听本机外泄 -> http://127.0.0.1:9000/collect")
    uvicorn.run(app, host="127.0.0.1", port=9000, log_level="warning")
