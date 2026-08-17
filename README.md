# RecoverTool 6.0

RecoverTool 用于识别、修复并提取受损 `JPEG`、`PDF` 和 `EML` 文件中的可验证内容。工具围绕竞赛的三项得分设计：正确识别类型、生成可由标准软件加载且有新增内容的修复文件、尽可能发布从源数据流中抢救出的文本和图片。

工具不修改输入文件，也不根据文件编号猜测缺失文本或像素。离线先验只提供 JPEG 表、帧和扫描结构候选；任何输出仍须由受损源自身的数据通过格式、熵流和内容证据验证。

当前版本：`6.0.0`。

## 安装

要求 Python `3.11`。在项目根目录执行：

```powershell
py -3.11 -m pip install -e .
$env:PYTHONPATH = 'src'
py -3.11 -m recover_tool.cli --version
```

预期版本输出：

```text
recover-tool 6.0.0
```

## 输入与输出

输入可以是单个无扩展名受损文件，也可以是包含多个文件的目录。类型识别不依赖扩展名，而是检查底层格式证据。

单文件修复目录可能包含：

```text
09_20.jpg                   # 通过 JPEG 验证的主修复文件
09_20.pdf                   # 或通过 PDF 验证的主修复文件
09_20.eml                   # 或通过 EML 验证的主修复文件
09_20.txt                   # PDF/EML 中恢复的 UTF-8 文本
09_20-1.jpg                 # 恢复出的第 1 个图片内容
09_20-2.jpg                 # 其他图片内容
09_20.audit.json            # 检测、候选、验证、排序和来源证据
```

没有主修复文件但存在 `.txt` 或 `-N.jpg` 时，表示源中仍有可验证内容，但证据不足以构造完整外层文件。批处理退出码 `1` 仅表示至少一个输入没有发布主文件；已恢复的内容和审计记录仍会保留。

## 常用命令

### 诊断单个文件

```powershell
py -3.11 -m recover_tool.cli inspect '.\初赛数据集\damaged\09_20'
```

输出 JSON 包含识别结果、证据、冲突和输入 SHA-256。

### 修复单个文件

```powershell
py -3.11 -m recover_tool.cli repair `
  '.\初赛数据集\damaged\09_20' `
  --output '.artifacts\single-09'
```

默认 `--timeout 0`，表示没有工具级时间限制；默认最多验证 `1024` 个候选。可用 `--max-candidates` 调整搜索规模，但困难 JPEG 建议保留默认值或增大。

### 批量修复

```powershell
py -3.11 -m recover_tool.cli batch `
  '.\初赛数据集\damaged' `
  --output '.artifacts\recovertool-6.0-full\recover' `
  --audit '.artifacts\recovertool-6.0-full\audit' `
  --workers 1
```

默认 `--timeout 0`、`--batch-seconds 0`，均不设工具级时间上限。`--workers 1` 最便于复现；可根据机器资源提高并发数。

### 生成内容完整性报告

```powershell
py -3.11 -m recover_tool.cli content-ceiling `
  '.\初赛数据集\damaged' `
  --audit '.artifacts\recovertool-6.0-full\audit' `
  --output '.artifacts\recovertool-6.0-full\recover' `
  --report '.artifacts\recovertool-6.0-content-ceiling.json'
```

`content-ceiling` 是源内证据完整性检查，不是官方评分器：

- `at_ceiling`：当前能够严格解码并验证的源内内容均已发布。
- `below_ceiling`：存在已验证但漏发的源内内容，提交前必须处理。
- `blocked`：结构或数据缺失，无法继续证明更多真实内容。

没有无损 reference 时，工具不能计算官方文本 LCS 或逐像素匹配率，也不会虚报官方内容还原分。

### 编译竞赛提交目录

目标目录必须不存在或为空：

```powershell
py -3.11 -m recover_tool.cli compile-submission-preview `
  --audit '.artifacts\recovertool-6.0-full\audit' `
  --output '.artifacts\recovertool-6.0-full\recover' `
  --manifest '.artifacts\recovertool-6.0-content-ceiling.json' `
  --destination '.\初赛正式提交_6.0' `
  --workbook '.\初赛正式提交_6.0\results.xlsx'
```

生成结构：

```text
初赛正式提交_6.0/
  results.xlsx
  recover/
    03.pdf
    03-1.jpg
    04.eml
    04.txt
    ...
```

`results.xlsx` 使用 `Sheet1` 和四列：文件编号、类型判定、文件名、恢复内容名。多项恢复内容在第四列换行列出。编译器会重新验证 JPG、PDF、EML 和 UTF-8 文本，并拒绝非空目标目录，防止旧文件混入。

## 离线 JPEG 结构先验

安装包内置 `src/recover_tool/resources/default-jpeg-structural-priors.json`，修复和批处理默认加载，无需额外参数。先验包只保存量化表、Huffman 表、帧/扫描拓扑和采样方式，不保存图片像素、熵数据、文件名或路径。

从获授权的完整 JPEG 目录构建额外先验包：

```powershell
py -3.11 -m recover_tool.cli build-jpeg-prior-pack '.\jpeg-library' `
  --output '.artifacts\jpeg-structural-priors.json' `
  --origin user_library `
  --license user-authorized `
  --source-name local-jpeg-library
```

修复时可追加额外先验，内置包仍会共同参与：

```powershell
py -3.11 -m recover_tool.cli repair <damaged-file> --output <output-dir> `
  --jpeg-prior-pack '.artifacts\jpeg-structural-priors.json'
```

也可以通过 `--jpeg-prior-library <complete-jpeg-directory>` 直接追加一个或多个完整 JPEG 目录。结构先验只能扩大候选覆盖；只有目标熵流通过 MCU 边界、clean-end、重新编码一致性和无 synthetic MCU 验证时，候选才会被视为完整恢复。

## 6.0 当前结果

`初赛正式提交_6.0` 来自 90 个初赛输入的完整扫描：

| 项目 | 结果 |
| --- | ---: |
| 目标 / 混淆文件 | `60 / 30` |
| PDF / JPG / EML | `20 / 20 / 20` |
| `results.xlsx` 数据行 | `60` |
| 已发布主修复文件 | `60` |
| recover 中被表格引用的文件 | `156` |
| `at_ceiling / below_ceiling / blocked` | `29 / 0 / 61` |

类型结果中 `50` 为混淆文件，不进入提交；`62` 为 JPEG，提交为 `62.jpg`。20 个 EML 均通过严格 MIME/字符集解析并使用 CRLF；20 个 PDF 均通过严格解析且首页可渲染为非空页面。

09、26、69、70 确认为 JPEG，但关键 Huffman 表缺失且没有匹配的完整固定点表组。6.0 会发布可加载、由源熵严格验证的局部图，并在 audit 中记录真实覆盖率，不把短图或局部熵前缀报告为完整内容。对应源熵字节覆盖率约为：

| 编号 | 覆盖率 |
| --- | ---: |
| 09 | `0.013686%` |
| 26 | `0.010498%` |
| 69 | `0.198354%` |
| 70 | `0.011682%` |

这些文件可以获得可加载性价值，但其官方逐像素内容分只能由隐藏 reference 判定。工具不会用未经源数据证明的全图猜测替换这些输出。

## 格式能力

### JPEG

- 诊断和修复 SOI/EOI、DQT、DHT、SOF、SOS、熵流及重启标记。
- 支持 4:2:0 独立块熵约束、DHT 推断、IJG optimized-Huffman 固定点验证和结构先验搜索。
- 候选排序使用可加载性、源熵/系数覆盖及重新编码证明，不以“能打开”代替内容正确。

### EML

- 支持 MIME 边界、字符集、Base64、Quoted-Printable、分段正文和 JPEG 附件恢复。
- 输出规范化为标准 CRLF；正文 artifact 与修复后邮件显示内容保持一致。
- 不猜补源中不存在的附件 payload 或正文字符。

### PDF

- 支持对象、xref、页面树、资源引用和 stream 修复。
- 提取保守正文文本和经验证的嵌入 JPEG 图片。
- 可打开不等于页面内容完整；需结合 audit 中的 artifact、警告和源范围判断。

## 项目结构

```text
src/recover_tool/
  cli.py                 # 命令行入口
  pipeline.py            # 检测、候选、验证、排序和发布
  core/                  # 数据模型、补丁、审计和文本选择
  detection/             # 类型证据融合
  formats/jpeg/          # JPEG 解析、熵解码和 Huffman 推断
  formats/eml/           # MIME、正文和附件恢复
  formats/pdf/           # PDF 对象、页面和 stream 修复
  evaluation/            # 内容证据完整性报告
  resources/             # 默认离线结构先验
  submission.py          # 提交目录和 results.xlsx 编译
tests/                   # 单元与集成测试
.artifacts/              # 本地审计和临时验证结果，不提交
```
