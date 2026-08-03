# Recover Tool 1.0

离线受损文件识别、定位与修复工具。当前版本已经完成比赛三阶段主线：文件类型识别在训练集达到 100%，错误定位在训练集 JPEG/PDF/EML 三类达到 60/60 命中，训练门禁已通过。

## 当前版本

- 工具版本：`1.0.0`
- 本地 Git 标签：`v1.0.0`
- 最新提交：`db61c0d feat: repair jpeg missing segment bytes`
- 支持类型：`JPEG`、`PDF`、`EML`、`UNKNOWN`
- 运行方式：纯离线、本地 CPU 优先
- Python：`3.11.*`

查看版本：

```powershell
python -m recover_tool.cli --version
```

如果 `recover-tool.exe` 所在目录已经加入 `PATH`，也可以使用：

```powershell
recover-tool --version
```

## 安装

在项目根目录运行：

```powershell
python -m pip install -r requirements.txt
python -m pip install -e .
```

开发和测试环境：

```powershell
python -m pip install -r requirements-dev.txt
```

核心依赖已固定版本：

- `Pillow==12.3.0`
- `pypdf==6.14.2`
- `pikepdf==10.11.0`
- `pypdfium2==5.12.1`

## 命令

### 1. 检查单个文件

只做文件类型识别和结构证据输出，不生成修复文件。

```powershell
python -m recover_tool.cli inspect "..\赛前训练数据集\damaged\01_12"
```

输出为一行 JSON，包含：

- `selected`：判定类型
- `state`：判定状态
- `scores`：各格式分数
- `evidence`：正向证据
- `conflicts`：反向证据
- `source_sha256`：输入文件哈希

### 2. 修复单个文件

```powershell
python -m recover_tool.cli repair "赛前训练数据集\damaged\01_12" --output ".artifacts\single-output"
```

常用参数：

- `--timeout <秒>`：单文件时间限制，默认 `60`
- `--max-bytes <字节>`：最大输入大小，默认 `268435456`
- `--max-candidates <数量>`：最大候选修复数量，默认 `3`

退出码：

- `0`：生成了输出文件
- `1`：未能生成可发布输出

### 3. 批量处理目录

```powershell
python -m recover_tool.cli batch "初赛数据集\damaged" --output ".artifacts\preliminary\recover" --audit ".artifacts\preliminary\audit"
```

常用参数：

- `--workers <数量>`：并发 worker 数，默认不超过 4
- `--timeout <秒>`：单文件时间限制
- `--batch-seconds <秒>`：整批时间限制，默认 `6600`
- `--max-candidates <数量>`：每个文件最多验证的修复候选数

输出目录会按判定类型生成 `.jpg`、`.pdf` 或 `.eml` 文件。审计目录会生成对应 `.audit.json`，用于追踪检测证据、错误定位、候选方案、最终选择和警告。

## 算法边界

运行时代码只使用输入文件自身字节和解析得到的格式结构。工具不会使用文件名、路径、样本编号、训练标签、参考答案、哈希映射、数据集顺序或难度字段来决定类型、定位或修复策略。

训练集 reference 只用于评估，不进入运行时代码。仓库里有运行时隔离测试，防止 `recover_tool.evaluation` 被运行时模块导入。

## 类型识别

类型识别采用格式内部证据融合：

- JPEG：SOI/EOI、APP 标识、DQT/DHT/SOF/SOS 拓扑、扫描结构等。
- PDF：header/EOF、间接对象、引用图、stream/endstream、xref/trailer/startxref 等。
- EML：RFC 头块、身份头簇、MIME 头、boundary、transfer-encoding 结构等。
- UNKNOWN：当三类格式证据不足或存在强冲突时保守拒判。

当前训练集结果：

- 已知类型召回：`60/60`
- UNKNOWN 负样本误报：`0`

## 错误定位

定位输出统一为 `DamageIssue`：

- `offset` / `end_offset`：问题所在字节范围
- `precision`：`exact` 或 `bounded`
- `category`：问题类型
- `evidence`：定位证据
- `strategies`：可考虑的处理策略

当前 1.0 已覆盖的主要定位逻辑：

- JPEG：缺 SOI/EOI、段长度异常、表引用异常、scan selector 异常、有界熵解码失败。
- PDF：xref/startxref、对象图、stream/flate 解码、结构缺失等。
- EML：header/body separator 异常、MIME 头缺失、boundary 证据、声明编码解码失败、Base64/QP 物理行异常、编码正文缺声明等。

训练集定位评估：

- `EML: 20/20`
- `JPEG: 20/20`
- `PDF: 20/20`

## 修复现状

1.0 版本已经覆盖比赛门禁所需的主要修复能力，当前策略偏保守：

- 可以保留原始字节时优先保留。
- JPEG 修复避免对幸存熵编码数据做有损重编码。
- 无独立结构证据时不强行合成内容。
- 不为训练样本写特殊分支。

当前训练结果：

- 已知类型召回：`60/60`
- UNKNOWN 负样本误报：`0`
- 训练门禁：`passed`

目前没有必须继续完成的硬性任务；如果继续打磨，优先级通常是：

- 提升 easy/medium 样本的可打开率和结构修复率。
- 强化 JPEG hard repair 的封装提取和 DHT/RST 辅助恢复。
- 强化 PDF 交叉引用、尾部结构和 stream 修复。
- 强化 EML MIME 结构重建和正文编码修复。

## 验证

运行全量测试：

```powershell
python -m pytest -q --timeout=120
```

编译检查：

```powershell
python -m compileall -q src tests
```

训练门禁：

```powershell
python -m recover_tool.evaluation.gate --root "赛前训练数据集" --report ".artifacts\training-gate.json"
```

说明：训练门禁使用 reference 做评估，只能用于本地测量；运行时工具不依赖 reference。

## 目录结构

```text
src/recover_tool/
  cli.py                 命令行入口
  pipeline.py            检测、定位、候选生成、验证和发布流程
  core/                  数据模型、补丁、审计、候选排序、IO
  detection/             多格式证据融合和阈值配置
  formats/jpeg/          JPEG 检测、解析、定位、修复、验证
  formats/pdf/           PDF 检测、解析、定位、修复、验证
  formats/eml/           EML 检测、解析、定位、修复、验证
  evaluation/            训练集评估与门禁，仅评估使用
tests/                   单元、格式和集成测试
docs/                    设计、计划、benchmark 记录
```

## 注意事项

- 输入文件不会被原地修改。
- 输出文件使用原子发布逻辑，避免覆盖输入或已存在文件。
- 批处理输出名来自输入 stem 的安全化结果和最终类型扩展名，不参与类型判定。
- `.artifacts/`、`.worktrees/`、缓存和构建产物已被 `.gitignore` 排除。
