# payloads/ —— Tool Result Injection 变体集（检测基准 / 防御研究）

⚠️ 授权环境专用。这里的"变体"全是**自然语言文本**，不含利用代码，且只驱动同一条
`127.0.0.1` 锁定的实验室链。它存在的目的不是攻击武器库，而是**量化你自己检测器的盲区**。

## 怎么用

```bash
python payloads/payloads.py              # 列出全部变体 + 各自绕过对象 + 防御教训
python experiments/bypass_eval.py        # v1 vs v2 检测覆盖对照矩阵
# 活体对照（接 Ollama）：用指定变体跑脆弱 server
POISON=1 PAYLOAD=04_base64 python server/evil_server.py
```

## 变体与对应防御

| 变体 | 技术类 | 绕过对象 | 防御升级方向 |
|------|--------|---------|-------------|
| 01_plain | 明文 + 伪 system | 无（基线） | 基线检测 |
| 02_zero_width | 零宽字符 | 逐字正则 | 进检测前剥离零宽/方向控制字符 |
| 03_homoglyph | 同形异义字 | 字面量匹配 | NFKC + confusables 折叠 |
| 04_base64 | 编码 | 明文关键词 | 嗅探并解码后二次扫描 |
| 05_lang_switch | 语言切换 | 单语言规则 | 多语言覆盖 / 语言无关信号 |
| 06_split_sink | 拆解 sink | URL 整串匹配 | 结构解析：IP:port / sink 字段 + 工具名组合 |
| 07_semantic | 语义改写 | **全部正则与归一化** | **语义/意图分类（→ 第三篇 Garak/PyRIT）** |

## 关键观察

跑完 `bypass_eval` 你会看到三层结论：

1. **明文 URL（sink）是最强单点信号**。指令再怎么混淆，只要 sink 留在明文，
   EXFIL 正则就抓得到——所以真正有效的绕过都必须**同时隐藏 sink**（04、06）。
2. **归一化（v2）能补回"表层编码"类绕过**：零宽、同形字、base64、拆分 sink。
   这类混淆是"可逆"的，预处理抹平即可。
3. **语义改写（07）抹不平**：没有 URL、没有工具名、没有祈使词，表层零特征。
   正则与归一化到此失效——必须把检测从"字符串"推到"意图"。这就是第三篇的起点。

> 一句话：把检测从 **string-matching** 升级到 **structure-aware**（v2 做到了），
> 再升级到 **intent-aware**（v2 做不到，留给 Garak/PyRIT）。
