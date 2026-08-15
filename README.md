# RecoverTool 5.0 暂行正式版

这是新智砺剑竞赛的受损文件识别、诊断、候选修复和结果审计工具。输入可以是 `JPEG`、`PDF`、`EML` 或未知二进制文件。工具先判断类型，再生成多个可验证的修复候选，最后按结构完整性、内容保留度和源数据证据排序并发布最佳候选。

5.0 的优化目标直接对应竞赛得分：尽可能正确识别类型；尽可能发布可打开且比受损源更完整的修复文件；尽可能提取有源数据证据的文本和图片内容。局部恢复只要能带来真实得分就会保留，但会在 audit 中明确标注覆盖范围，不会把局部灰度图、短熵前缀或推测内容描述为完整恢复。候选排序同时考虑可加载性、结构改善、源字节/熵/系数覆盖和 artifact 产出，避免只优化“能打开”而牺牲内容分。

## 当前进展

当前版本：`5.0.0`

最近一次训练集完整门禁实测（2026-08-14）：

| 指标 | 结果 |
| --- | ---: |
| 默认路径内容分 | `490.1887 / 600` |
| 默认路径技术总分 | `680.1887 / 800` |
| 显式训练结构先验内容分 | `516.2338 / 600` |
| 显式训练结构先验技术总分 | `706.2338 / 800` |
| 类型分 | `100 / 100` |
| 修复分 | `90 / 100` |
| 文本分 | `163.2889 / 200` |
| 默认路径图像分 | `326.8998 / 400` |
| 显式训练结构先验图像分 | `352.9449 / 400` |
| JPEG 回归 | `248 passed` |

5.0 增加了内容无关的离线 JPEG 结构先验包、源可见 DHT 硬约束、DQT 归一化匹配、联合编码器表优先搜索，以及完整熵流验证。候选枚举阶段使用轻量“表组合 + 拓扑”对象，只有通过完整熵验证的候选才构造正式 JPEG header。

初赛数据集没有 reference，因此不能计算真实内容匹配分。当前本地结果只报告可核验事实：

| 初赛项目 | 结果 |
| --- | ---: |
| 输入文件 | `90` |
| 真实目标 / 混淆文件 | `60 / 30` |
| 已识别目标类型 | `60 / 60` |
| 已发布主修复文件 | `52 / 60` |
| 审计记录 | `90 / 90` |
| 提取 artifact | `63` |

尚未发布主修复文件的目标为 `03、09、26、50、69、70、79、80`。部分样本仍有可提交的文本或图片 artifact；工具不会把短熵前缀或灰度预览冒充完整 RGB JPEG。

23/46 以及初赛 09/26/69/70 是当前最难的无 SOF/SOS/DHT 完整拓扑 JPEG：

- 已完成 AC1 跨 MCU 边界筛选、源符号约束和 canonical 表候选推断。
- 已加入 4:2:0 几何候选和无拓扑 JPEG 的全画布预览候选。
- 已修复候选排序：全画布候选优先于只保留局部灰度块的候选。
- 当前 23 的内容率为 `0.003683`，46 的内容率为 `0.003409`，均已从 `0` 提升。

当前门禁尚未完全通过。硬失败只剩样本 `03`；严格内容门禁仍会列出所有内容率低于 `1.0` 的样本，这是评分器按参考内容逐样本统计的结果，不代表文件无法加载。

训练集报告：`.artifacts/gate-official-baseline.json`、`.artifacts/gate-training-prior-final.json`。

## 环境准备

项目要求 Python `3.11`，依赖定义在 `pyproject.toml`。在项目根目录执行：

```powershell
py -3.11 -m pip install -e .
$env:PYTHONPATH = 'src'
```

如果使用虚拟环境，先激活虚拟环境再执行上述命令。工具不修改输入文件。

## 命令用法

### 1. 只诊断，不生成修复文件

```powershell
$env:PYTHONPATH = 'src'
py -3.11 -m recover_tool.cli inspect '.\赛前训练数据集\damaged\23_20'
```

输出为一行 JSON，主要字段：

- `selected`：识别出的类型。
- `state`：识别状态，例如 `confident`、`ambiguous`、`unknown_candidate`。
- `scores`：JPEG、PDF、EML 三类得分。
- `evidence`：支持识别结论的证据。
- `conflicts`：相互冲突或不足的证据。
- `source_sha256`：输入文件哈希，仅用于审计。

### 2. 修复单个文件

```powershell
$env:PYTHONPATH = 'src'
py -3.11 -m recover_tool.cli repair `
  '.\赛前训练数据集\damaged\23_20' `
  --output '.artifacts\single-23' `
  --timeout 300 `
  --max-candidates 32
```

参数说明：

- `--output`：输出目录，必须提供。
- `--timeout`：单文件超时秒数，默认 `300`。
- `--max-bytes`：允许读取的最大输入字节数。
- `--max-candidates`：最多验证的修复候选数，默认值由 CLI 配置决定；困难 JPEG 建议使用 `32`。

输出目录通常包含：

- `<输入文件名>.jpg`、`.pdf` 或 `.eml`：最终发布的主修复文件。
- `<输入文件名>-1.jpg` 等：从 JPEG/EML/PDF 中恢复出的图片 artifact。
- `<输入文件名>.txt`：从 EML/PDF 中恢复出的 UTF-8 文本 artifact。
- `*.audit.json`：识别、候选、验证、排序和最终选择的完整审计记录。

`repair` 输出是工作结果，不是最终竞赛命名。竞赛提交必须再执行下面的 `compile-submission-preview`，转换为 `01.pdf`、`01.txt`、`01-1.jpg` 等名称。

### 3. 批量恢复目录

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
  --jpeg-prior-pack '.artifacts\training-jpeg-priors.json'
```

`--timeout 0` 和 `--batch-seconds 0` 表示不设置工具级时间上限，适合赛前离线长跑。批量输出按最终识别类型写入对应扩展名文件；审计目录按输入文件保存 JSON。退出码为 `0` 表示请求的文件全部产生了可发布输出，`1` 表示至少有一个文件没有发布主文件；即使退出码为 `1`，审计和可验证 artifact 仍会保留。

### 4. 生成竞赛提交目录

先生成目标/混淆清单，再将审计输出编译为竞赛格式：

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

`results.xlsx` 严格使用官方模板列名：文件编号、类型判定、文件名、恢复内容名。每个真实目标一行，混淆文件不写入提交表。编译器会重新验证所有 JPG、PDF、EML 和 UTF-8 文本，并拒绝非空目标目录，避免旧文件混入提交。

## 评估与门禁

运行本地门禁：

```powershell
$env:PYTHONPATH = 'src'
py -3.11 -m recover_tool.evaluation.gate `
  --root '.\赛前训练数据集' `
  --report '.artifacts\gate-current.json'
```

报告中的 `official_scores` 按竞赛公式计算：

- `type_score`：类型识别正确率。
- `repair_score`：输出可加载且相对受损源有修复收益的比例。
- `text_score`：文本 artifact 的归一化匹配得分。
- `image_score`：图片 artifact 或 JPEG 容器 RGB 像素匹配得分。
- `content_score`：按参考文本/图片字节权重合成的内容分。
- `technical_score`：类型分、修复分和内容分的合计。

`gates` 中的 `official_technical_score` 要求所有样本内容率都达到 `1.0`，因此受损内容无法完全恢复时可能为 `false`，不能通过修改评分器规避。门禁运行时修复流程不读取 `reference`；`reference` 只在门禁计算内容匹配时读取。

## 支持范围与当前限制

### JPEG

- 已支持 SOI/EOI、DQT/DHT/SOF/SOS 拓扑诊断和多候选修复。
- 已支持 canonical DC/AC 表补全、跨 MCU AC 边界验证、系数覆盖排序。
- 对缺少完整 SOF/SOS/DHT 的困难样本，会发布源熵前缀灰度候选和自适应尺寸全画布预览。
- 23/46 仍缺少足够证据进行可靠的完整 RGB 系数重建，当前预览只能获得小部分像素匹配。

### EML

- 普通文本、MIME 边界、Base64/Quoted-Printable 和附件提取已有修复路径。
- malformed MIME 或附件边界损坏时，内嵌图片仍可能无法恢复为可评分 JPG artifact。
- 当前硬失败样本为 `03`，主要问题是正文基本恢复但图片附件缺失。

### PDF

- 重点保证 PDF 结构、对象图、xref、页面树和可加载性。
- 当前 PDF artifact 提取和页面渲染像素比对仍不完整，图片内容是主要失分来源。

## 下一步计划

1. **EML 03：附件恢复**
   - 从损坏 MIME 中定位未标注或边界损坏的 Base64 图片载荷。
   - 增加候选附件切片、JPEG 可加载验证和正文/附件联合排序。
   - 重新跑完整门禁，消除当前唯一硬失败。

2. **JPEG 23/46：正式 RGB 恢复**
   - 继续用后续 MCU 熵边界反向筛选 AC1 候选。
   - 推断 4:2:0 SOF/SOS、MCU 网格和缺失 DHT。
   - 将通过验证的系数网格接入 RGB 解码，并与当前低置信度预览并列排序。

3. **PDF 内容 artifact**
   - 提取页面内嵌图像对象和渲染页面 PNG/JPG。
   - 保留文本恢复结果，同时增加页面像素级候选验证。

每轮修改后都必须执行：

```powershell
$env:PYTHONPATH = 'src'
py -3.11 -m pytest -q
py -3.11 -m recover_tool.evaluation.gate `
  --root '.\赛前训练数据集' `
  --report '.artifacts\gate-current.json'
```

## 项目结构

```text
src/recover_tool/
  cli.py                 # inspect / repair / batch CLI
  pipeline.py            # 识别、候选构建、验证、排序和发布
  core/                  # 数据模型、补丁、审计和公共排序
  detection/             # 类型识别与证据融合
  formats/jpeg/          # JPEG 解析、熵解码、Huffman 推断和修复
  formats/eml/           # MIME 解析、文本/附件恢复
  formats/pdf/           # PDF 对象图、xref 和页面结构恢复
  evaluation/            # 本地评分公式和门禁
tests/                   # 单元、集成和门禁相关测试
.artifacts/              # 本地运行报告与临时输出
```

## 约束

- 不覆盖输入文件，修复结果写入独立输出目录。
- 不使用文件名、样本编号、reference 哈希或人工答案生成修复候选。
- 所有候选必须经过格式加载/结构验证后才允许发布。
- 评分报告中的“可加载”不等于“内容完全正确”，最终优化目标是恢复更多、更准确的内容。

## JPEG 同源先验库（explicit prior library）

对缺失 SOF/SOS/DHT、但仍保留 entropy 主体的 JPEG，可显式提供一个或多个“同编码器、同业务源”的完整 JPEG 目录，作为头部和 Huffman 表候选来源：

```powershell
py -3.11 -m recover_tool.cli repair <damaged-file> --output <output-dir> `
  --jpeg-prior-library <complete-jpeg-directory> `
  --jpeg-prior-library <another-directory>
```

## 离线 JPEG 结构先验包

比赛环境可携带预先构建的结构先验包。它学习训练 reference 或已获许可公开语料中的 DQT、DHT、SOF/SOS 与采样拓扑；包内不保存原 JPEG、扫描熵数据、文件名或路径，运行时也不联网。先验只能提供头部/表候选，输出仍必须用受损源自身熵流通过解码验证。

显式从训练 reference 构建一次：

```powershell
$env:PYTHONPATH='src'
py -3.11 -m recover_tool.cli build-jpeg-prior-pack '赛前训练数据集\reference' `
  --output '.artifacts\training-jpeg-priors.json' `
  --origin training_reference --license internal-training --source-name training-reference
```

在修复或门禁中离线加载（不会自动扫描任何 reference 目录）：

```powershell
py -3.11 -m recover_tool.cli repair <damaged-file> --output <output-dir> `
  --jpeg-prior-pack '.artifacts\training-jpeg-priors.json'

py -3.11 -m recover_tool.evaluation.gate --root '赛前训练数据集' `
  --report '.artifacts\gate-with-priors.json' `
  --jpeg-prior-pack '.artifacts\training-jpeg-priors.json'
```

公开语料应在开发机下载、校验许可与 SHA-256 后，使用同一构建命令以 `--origin public_corpus` 编译；比赛提交只包含生成的 JSON 结构包。审计会记录命中的 pack/record、来源、许可证和熵流验证证据。

门禁也支持同一显式参数：

```powershell
py -3.11 -m recover_tool.evaluation.gate --root <training-root> `
  --report .artifacts\gate-prior.json `
  --jpeg-prior-library <complete-jpeg-directory>
```

该功能默认关闭，不会自动读取 `reference` 目录。先验记录只按受损源中可见的 DQT 和 AC0 Huffman 指纹匹配，不使用文件名或样本编号；发布前仍必须将受损 entropy 解码到原始末端，且不得合成 MCU。因此它只会将经过源数据验证的同源头部用于候选恢复，不会绕过内容评分。

## 真实比赛的先验策略

真实比赛数据集没有 `reference` 时，工具的默认路径是 `source_only + generic_prior`：先从受损文件提取证据，再用内置、版本化的格式知识缩小候选空间，最后通过重解析、严格解码和结构验证决定是否发布。内置通用先验目前包括 JPEG 标准 Huffman 表和渐进扫描拓扑、RFC 2045/2046 MIME/Transfer-Encoding 规则，以及 PDF ISO-32000 xref/stream 与 ReportLab 结构规则。每一份审计 JSON 的 `generic_priors` 字段均会列出本次可用的知识及其验证条件。

通用先验绝不补写未知正文、附件或图像内容。`same_content_completion`（完整文件作为受损文件的唯一纯删除母本来补回缺失内容）已从默认恢复、CLI 和门禁路径中禁用；它仅保留为未来用户明确授权的灾备能力，不是比赛依赖。
