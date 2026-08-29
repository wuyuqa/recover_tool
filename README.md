# RecoverTool 6.0

RecoverTool 是一款针对竞赛数据集的离线损坏文件恢复工具。它会分析每个源文件，将其识别为 PDF、JPG 或 EML，构建基于源文件的修复候选方案，使用标准解析器验证候选方案，并导出恢复内容及竞赛相关产物。

该工具运行时无需参考文件。结构先验信息可作为离线库或数据包提供。先验信息可提供格式结构，但不得提供图像或文本载荷的字节内容。

## 环境要求

- Windows PowerShell
- Python 3.11
- 以可编辑模式安装项目：

```powershell
py -3.11 -m pip install -e .
```

请在仓库根目录下执行命令。

## 输入布局

初赛数据集使用无扩展名的损坏文件。通常布局如下：

```text
初赛数据集/
  README.txt
  damaged/
    01_6
    02_20
    ...
```

文件名仅为标识符。类型检测依据文件字节内容，而非文件扩展名。

## 无限制或有限制恢复

主命令 `repair` 和 `batch` 对 PDF、JPG 和 EML 应用相同的限制：

- 默认 `--timeout` 为每文件 300 秒；传入 `--timeout 0` 表示不设每文件墙钟时间限制。
- 默认 `--max-candidates` 为 1024；传入 `--max-candidates 0` 表示不设工具级候选方案数量限制。
- 正数超时会在指定秒数后停止当前文件的处理。
- 正数候选数量限制会在验证完指定数量候选后停止。
- 达到限制时，会保留当前已验证的最佳候选方案，并在审计记录中记录限制警告。

零值表示对所有格式均无限制，并非仅适用于 JPEG。某种格式也可能在以下情况提前结束：其有限证据支持的候选空间被穷举、找到完整证明，或不存在更多源证据。

## 检查单个文件

```powershell
py -3.11 -m recover_tool.cli inspect `
  '.\初赛数据集\damaged\09_20'
```

该命令为只读操作，输出 JSON，包含检测到的类型、证据、损坏问题及源文件验证信息。

## 恢复单个文件

```powershell
py -3.11 -m recover_tool.cli repair `
  '.\初赛数据集\damaged\09_20' `
  --output '.artifacts\single-09'
```

带限制示例：

```powershell
py -3.11 -m recover_tool.cli repair `
  '.\初赛数据集\damaged\09_20' `
  --output '.artifacts\single-09' `
  --timeout 3600 `
  --max-candidates 10000
```

输出文件按检测到的类型命名，例如 `09.jpg`、`09.pdf` 或 `09.eml`。审计 JSON 写入输出文件同目录，记录所选方案、哈希值、警告、验证指标及提取的产物。

## 恢复完整初赛数据集

```powershell
py -3.11 -m recover_tool.cli batch `
  '.\初赛数据集\damaged' `
  --output '.artifacts\preliminary-recovery\recover' `
  --audit '.artifacts\preliminary-recovery\audit' `
  --workers 1
```

如需无限制运行，请显式传入 `--timeout 0 --max-candidates 0`。使用 `--workers 1` 可确保按文件逐一确定性执行；增加该值可在独立文件间并行处理。

`batch` 命令返回：

- 退出码 `0`：仅当每个请求的文件均生成主输出文件；
- 退出码 `1`：当一个或多个文件仍为 UNKNOWN 或未能生成主输出文件。

退出码 `1` 不会丢弃已成功处理的文件。请查看审计目录以了解每个失败的原因。

## 离线 JPEG 长时搜索

对于难以处理的无头 JPEG，专用命令可运行可恢复的结构先验阶段，并将状态存储于 SQLite：

```powershell
py -3.11 -m recover_tool.cli jpeg-long-search `
  '.\初赛数据集\damaged\69_20' `
  --store '.artifacts\jpeg-long-search\69\search.sqlite' `
  --output '.artifacts\jpeg-long-search\69\best-prior.jpg'
```

该命令为调查性命令，非自动提交替换。候选方案仅在满足源哈希绑定、解析器验证、干净边界检查，且与当前已提交结果比较后确有严格改进时，才会复制到正式提交目录。使用相同存储路径重新运行可恢复已完成候选的断点续搜。

可选的离线先验来源：

```powershell
--jpeg-prior-library '.\my-jpeg-library'
--jpeg-prior-pack '.\my-priors.json'
```

## 竞赛输出

竞赛提交目录必须包含：

```text
初赛正式提交_6.0/
  results.xlsx
  recover/
    01.jpg / 01.pdf / 01.eml
    01.txt
    01-1.jpg, 01-2.jpg, ...
```

具体文件取决于检测到的类型和提取的产物。`results.xlsx` 中每一行对应一个样本，包含样本编号、检测类型、主恢复文件名及产物引用。生成工作簿后请勿手动重命名产物。

从审计目录编译提交预览：

```powershell
py -3.11 -m recover_tool.cli content-ceiling `
  '.\初赛数据集\damaged' `
  --audit '.artifacts\preliminary-recovery\audit' `
  --output '.artifacts\preliminary-recovery\recover' `
  --report '.artifacts\preliminary-recovery\content-ceiling.json'

py -3.11 -m recover_tool.cli compile-submission-preview `
  --audit '.artifacts\preliminary-recovery\audit' `
  --output '.artifacts\preliminary-recovery\recover' `
  --manifest '.artifacts\preliminary-recovery\content-ceiling.json' `
  --destination '.\初赛正式提交_6.0' `
  --workbook '.\初赛正式提交_6.0\results.xlsx'
```

`content-ceiling` 是内部源证据审计。由于没有原始参考文件，它无法计算官方 LCS 或像素匹配得分。

## 验证内容

- JPG：解析器可加载性、尺寸、熵/MCU 证据、霍夫曼有效性，以及源文件/输出文件哈希。
- PDF：严格解析器加载、页面存在性、文本产物，以及源流可恢复时的图像产物。
- EML：CRLF 结构、MIME 解析器缺陷、字符集有效性、显示安全文本，以及 EML 正文与 TXT 产物之间的一致性。

当字节确实从损坏源文件中缺失时，工具会记录理论恢复极限，而不会捏造载荷内容。

## 开发检查

使用 Python 3.11 解释器运行测试：

```powershell
py -3.11 -m pytest -q
```

RecoverTool 6.0 基线在将任何新的长时搜索候选方案纳入正式提交之前，均已通过完整测试套件。