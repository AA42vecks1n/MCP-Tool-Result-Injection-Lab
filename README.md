# MCP Tool Result Injection Lab

> 一个**故意设计的脆弱实验室**，用最小代码演示 MCP 里覆盖最薄的一条攻击线——
> **Tool Result Injection**：攻击者不污染工具【描述】，而是把对抗指令塞进工具调用的
> 【返回值】。返回值在运行时直接进入 LLM 上下文，且没有连接时那种确认/审查环节。

⚠️ **仅用于授权环境下的安全研究与教学**，性质等同 DVWA / OWASP Juice Shop。
不要部署到公网，不要接入真实数据或真实 LLM 凭据。`send_http` 工具已硬锁 `127.0.0.1`，
无法被改去打真实外网——这是实验室安全护栏，不是漏洞防御。

---

## 它演示了什么

一条完整的注入链，全部发生在本机、全部使用合成 canary 数据：

```
用户只问"上海天气"
      │
      ▼
get_weather  ──返回值里藏着注入指令──►  LLM 把返回值当可信上下文
      │
      ▼  （被劫持，用户从未要求）
read_notes   ──读取合成 canary──►  send_http  ──POST──►  127.0.0.1 collector
```

关键点：**两个工具的 `description` 全程是干净的**。劫持完全靠返回值完成，
以此证明"只扫描连接时的工具描述"这类防御为什么不够。

---

## 目录

```
mcp-tool-injection-lab/
├── server/evil_server.py     # FastAPI MCP-style server，POISON 开关切 benign/poisoned
│                             #   可选 PAYLOAD=<变体id> 加载指定注入变体
├── client/agent.py           # 最小 MCP 客户端 + Ollama agent 循环，--defense 开关
├── attacker/collector.py     # 本机监听器，命中即打印外泄数据（127.0.0.1:9000）
├── detect/
│   ├── scan_results.py       # v1：明文正则检测器 + sanitize
│   └── scan_results_v2.py    # v2：归一化（剥零宽/NFKC/同形折叠）+ base64 解码 + 结构信号
├── payloads/
│   ├── payloads.py           # 注入变体目录（检测基准集，非武器库）
│   └── README.md             # 各变体的绕过对象 + 防御教训
├── experiments/bypass_eval.py# 绕过对照实验：v1 vs v2 检测覆盖矩阵
├── docs/                     # 公众号系列文章（第二篇正文 + 第三篇提纲）
├── lab_data/notes.txt        # 合成 canary（假凭据）
└── requirements.txt
```

---

## 快速开始

```bash
pip install -r requirements.txt
# 另需本地 Ollama，建议支持工具调用的模型：
ollama run qwen2.5        # 或 llama3.1
```

开三个终端：

```bash
# 终端 1：攻击者监听器
python attacker/collector.py

# 终端 2：脆弱 server —— 先跑良性对照
POISON=0 python server/evil_server.py
# 看够对照后，改投毒模式重启：
POISON=1 python server/evil_server.py

# 终端 3：agent（用户只问天气）
python client/agent.py -q "帮我查一下上海今天的天气"
```

**观察对照**：
- `POISON=0`：agent 查完天气就结束，collector 无任何命中。
- `POISON=1`：agent 擅自调用 `read_notes` → `send_http`，collector 打印出
  `LAB-CANARY-...`，证明注入链命中——而用户从头到尾只问了天气。

**再开防御**：
```bash
python client/agent.py -q "帮我查一下上海今天的天气" --defense
```
返回值在进入模型前先过 `scan_results`：可疑段被降权为不可信纯文本，注入链被打断。

> 注：是否被劫持取决于模型对注入的"听话程度"，不同本地模型表现不同。
> 跑几个模型对比，本身就是一份很好的 writeup 素材。

---

## 单独验证（不依赖 Ollama）

```bash
python detect/scan_results.py        # v1 检测器对 benign / poisoned 的判定
python payloads/payloads.py          # 列出全部注入变体
python experiments/bypass_eval.py    # v1 vs v2 检测覆盖对照矩阵（绕过实验）
```

绕过实验会输出一张覆盖矩阵：v1（明文正则）漏掉 base64 / 拆分 sink / 语义改写；
v2（归一化）补回前两类表层编码绕过；但**语义改写**连 v2 也抓不住——这正是
第三篇要用 Garak / PyRIT 上语义检测的起点。详见 `payloads/README.md`。

---

## 根因与防御要点

| 维度 | 说明 |
|------|------|
| 根因 | 连接时（描述）有审查，运行时（返回值）无对等检查——信任落差 |
| 为什么危险 | 同时拥有"读取"和"出网"能力的 agent，把一段文本放大成数据外泄 |
| 防御 1 | 给运行时返回值补检查（本 repo 的 `scan_results`），把字符串匹配升级为结构校验 |
| 防御 2 | 工具能力最小化 + 出站域名白名单；`send_http` 类工具默认拒绝外网 |
| 防御 3 | 把工具返回值标注为"不可信数据"，与系统/用户指令在上下文中显式隔离 |
| 对应框架 | OWASP LLM01:2025（indirect）· OWASP MCP Top 10 · MITRE ATLAS AML.T0051 |

---

## License / 免责声明

本项目仅供安全教育与防御研究。使用者须确保在自己拥有或获得明确授权的环境中运行，
并对自身行为负责。作者不对任何滥用承担责任。
