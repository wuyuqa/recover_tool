# RecoverTool 5.0 暂行正式版

RecoverTool 用于识别、修复并提取受损的 JPEG、PDF、EML 文件内容，面向新智砺剑竞赛初赛数据集。

工具的目标直接对应竞赛提交效果：尽可能正确识别文件类型；尽可能发布可打开且比受损源更完整的修复文件；尽可能提取有源数据证据的文本和图片内容。候选排序同时考虑格式可加载性、结构改善、源字节/熵/系数覆盖和 artifact 产出，避免只优化“能打开”而牺牲内容恢复。

局部恢复只要有真实价值就会保留，但 audit 会准确记录其覆盖范围。工具不会把局部灰度图、短熵前缀或推测内容描述为完整恢复。

当前版本：`5.0.0`

## 初赛现状

当前最佳本地恢复结果的可核验统计：

| 项目 | 结果 |
| --- | ---: |
| 输入文件 | `90` |
| 真实目标 / 混淆文件 | `60 / 30` |
| 已识别目标类型 | `60 / 60` |
| 已发布主修复文件 | `52 / 60` |
| 审计记录 | `90 / 90` |
| 提取 artifact | `63` |

尚未发布主修复文件的目标为 `03、09、26、50、69、70、79、80`。其中部分仍有可提交的文本或图片 artifact。困难 JPEG 会继续保存可验证的局部内容，但不会以完整彩色恢复文件的名义发布。

## 环境准备

项目要求 Python `3.11`。在项目根目录执行：

```powershell
py -3.11 -m pip install -e .
$env:PYTHONPATH = 'src'
```

工具不会修改任何输入文件，所有结果都写入独立目录。

## 常用命令

### 1. 诊断单个文件

```powershell
$env:PYTHONPATH = 'src'
py -3.11 -m recover_tool.cli inspect '.\初赛数据集\damaged\09_20'
```

输出为一行 JSON，包含：

- `selected`：识别出的类型。
- `state`：识别状态，如 `confident`、`ambiguous`、`unknown_candidate`。
- `scores`、`evidence`、`conflicts`：类型判断的本地证据。
- `source_sha256`：输入文件哈希，用于审计。

### 2. 修复单个文件

```powershell
$env:PYTHONPATH = 'src'
py -3.11 -m recover_tool.cli repair `
  '.\初赛数据集\damaged\09_20' `
  --output '.artifacts\single-09' `
  --timeout 0 `
  --max-candidates 64
```

参数：

- `--output`：输出目录，必填。
- `--timeout`：单文件的工具级时间上限（秒）；`0` 表示不设上限。
- `--max-bytes`：允许读取的最大输入字节数。
- `--max-candidates`：最多验证的候选数量。困难 JPEG 可增大该值，但完整熵验证可能耗时较长。

输出目录通常包含：

- `<输入文件名>.jpg`、`.pdf` 或 `.eml`：通过格式验证的主修复文件。
- `<输入文件名>-1.jpg` 等：从 JPEG、EML 或 PDF 中恢复的图片 artifact。
- `<输入文件名>.txt`：从 EML 或 PDF 中恢复的 UTF-8 文本 artifact。
- `<输入文件名>.audit.json`：候选、验证、排序和最终选择的完整审计记录。

### 3. 批量恢复初赛数据集

```powershell
$env:PYTHONPATH = 'src'
py -3.11 -m recover_tool.cli batch `
  '.\初赛数据集\damaged' `
  --output '.artifacts\preliminary-5.0\recover' `
  --audit '.artifacts\preliminary-5.0\audit' `
  --workers 1 `
  --timeout 0 `
  --batch-seconds 0 `
  --max-candidates 64 `
  --jpeg-prior-pack '.artifacts\jpeg-structural-priors.json'
```

`--timeout 0` 和 `--batch-seconds 0` 表示不设置工具级时间上限，适合赛前离线长跑。退出码为 `1` 仅表示至少一个文件没有发布主修复文件；该文件的审计和可验证 artifact 仍会保留。

### 4. 生成竞赛提交目录

先生成目标/混淆清单，再将审计和恢复输出编译为竞赛格式：

```powershell
$env:PYTHONPATH = 'src'
py -3.11 -m recover_tool.cli content-ceiling `
  '.\初赛数据集\damaged' `
  --audit '.artifacts\preliminary-5.0\audit' `
  --output '.artifacts\preliminary-5.0\recover' `
  --report '.artifacts\preliminary-5.0\content-ceiling.json'

py -3.11 -m recover_tool.cli compile-submission-preview `
  --audit '.artifacts\preliminary-5.0\audit' `
  --output '.artifacts\preliminary-5.0\recover' `
  --manifest '.artifacts\preliminary-5.0\content-ceiling.json' `
  --destination '.\初赛提交_5.0' `
  --workbook '.\初赛提交_5.0\results.xlsx'
```

最终目录结构：

```text
初赛提交_5.0/
  recover/
    01.jpg
    02.pdf
    02.txt
    02-1.jpg
    ...
  results.xlsx
```

编译器会重新验证所有 JPG、PDF、EML 和 UTF-8 文本，并拒绝使用非空目标目录，避免旧文件混入提交。`results.xlsx` 严格使用官方模板的 `Sheet1` 工作表、列名和列宽：文件编号、类型判定、文件名、恢复内容名。混淆文件不会写入结果表。

## JPEG 离线结构先验

困难 JPEG 可能缺少 SOF、SOS 或 DHT，但仍保留大部分熵流。RecoverTool 可以加载由完整 JPEG 样本提取的离线结构先验包，作为 DQT、DHT、SOF/SOS 和采样拓扑的候选来源。

先验包只保存内容无关的结构信息，不保存图片像素、扫描熵数据、文件名或路径；运行时不联网。先验不能补写未知图像内容，最终候选仍必须使用受损文件自身的熵流，通过完整 MCU、clean end、无 synthetic MCU 的解码验证后才能发布。

从经授权的完整 JPEG 目录构建先验包：

```powershell
$env:PYTHONPATH = 'src'
py -3.11 -m recover_tool.cli build-jpeg-prior-pack '.\jpeg-library' `
  --output '.artifacts\jpeg-structural-priors.json' `
  --origin user_library `
  --license user-authorized `
  --source-name local-jpeg-library
```

在修复时加载：

```powershell
py -3.11 -m recover_tool.cli repair <damaged-file> --output <output-dir> `
  --jpeg-prior-pack '.artifacts\jpeg-structural-priors.json'
```

也可以使用一个或多个完整 JPEG 目录作为直接结构候选来源：

```powershell
py -3.11 -m recover_tool.cli repair <damaged-file> --output <output-dir> `
  --jpeg-prior-library <complete-jpeg-directory>
```

## 当前能力与限制

### JPEG

- 支持 SOI/EOI、DQT/DHT/SOF/SOS 拓扑诊断和多候选修复。
- 支持 canonical DC/AC 表推断、跨 MCU 边界验证、系数覆盖排序和完整熵流验证。
- 支持 DQT 归一化匹配、源可见 DHT 硬约束、联合编码器表优先搜索和轻量候选枚举。
- 对缺少多张关键 Huffman 表的文件，完整彩色恢复需要足够的受损源熵流证据；无法证明时只发布可验证的局部结果和 artifact。

### EML

- 支持邮件正文、MIME 边界、Base64、Quoted-Printable 和附件提取。
- MIME 边界或附件载荷本身缺失时，工具不会通过猜测补写未知附件内容。

### PDF

- 支持 PDF 结构、对象图、xref、页面树和流修复。
- 支持恢复可解析文本和可验证的内嵌图片 artifact。

## 约束

- 不覆盖输入文件。
- 不通过文件名、样本编号或人工答案生成修复内容。
- 所有发布候选必须经过相应格式的加载或结构验证。
- 可加载不等于内容完整；audit 中的内容范围和验证指标是判断恢复效果的依据。

## 项目结构

```text
src/recover_tool/
  cli.py                 # inspect / repair / batch / submission CLI
  pipeline.py            # 识别、候选构建、验证、排序和发布
  core/                  # 数据模型、补丁、审计和公共排序
  detection/             # 类型识别与证据融合
  formats/jpeg/          # JPEG 解析、熵解码、Huffman 推断和修复
  formats/eml/           # MIME 解析、文本和附件恢复
  formats/pdf/           # PDF 对象图、xref 和页面结构恢复
  submission.py          # 竞赛提交目录与 results.xlsx 编译
tests/                   # 单元和集成测试
.artifacts/              # 本地运行报告与临时输出
```
