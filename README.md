# RecoverTool

离线文件修复与内容提取工具，支持 PDF、JPEG、EML。工具会先识别文件类型，再生成并验证多个修复候选，最后输出可打开的修复文件和可评分的文本/图片材料。

## 输入

输入可以是单个受损文件，也可以是包含受损文件的目录。文件名不要求带扩展名，例如 `初赛数据集/damaged/09_20`。

## 常用命令

```powershell
# 检查文件类型和损坏特征
py -3.11 -m recover_tool.cli inspect <受损文件>

# 修复单个文件
py -3.11 -m recover_tool.cli repair <受损文件> --output <输出目录>

# 批量修复并生成审计记录
py -3.11 -m recover_tool.cli batch <受损目录> `
  --output <输出目录> --audit <审计目录>

# 长时搜索困难 JPEG 的结构候选（可断点续跑）
py -3.11 -m recover_tool.cli jpeg-long-search <受损文件> `
  --store <search.sqlite> --output <best-prior.jpg> `
  --prior-candidates 10000
```

## 完整 CLI

```powershell
# 构建离线 JPEG 先验包
py -3.11 -m recover_tool.cli build-jpeg-prior-pack <JPEG目录> `
  --output <priors.json> --origin user_library `
  --license "自有数据" --source-name "my-library"

# 估计可恢复内容上限（可选 reference）
py -3.11 -m recover_tool.cli content-ceiling <受损目录> `
  --audit <审计目录> --output <恢复目录> `
  --report <ceiling.json> [--reference <reference目录>]

# 按竞赛模板整理提交目录并生成 Excel
py -3.11 -m recover_tool.cli compile-submission-preview `
  --audit <审计目录> --output <恢复目录> `
  --destination <提交目录> --workbook <results.xlsx> `
  --manifest <manifest.json>
```

所有命令都会在标准输出打印 JSON 摘要；失败时返回非零退出码。

`inspect` 输出检测类型、损坏区间和诊断信息；`repair` 输出单文件修复结果；`batch` 输出每个文件的结果并写入审计目录；`jpeg-long-search` 输出候选数量、验证证据和最佳 JPEG；`content-ceiling` 输出理论可恢复内容清单；`compile-submission-preview` 输出最终提交目录和工作簿路径。

`repair` 和 `batch` 支持 `--timeout`、`--max-candidates`；设置为 `0` 表示不设上限。JPEG 先验库可通过 `--jpeg-prior-library` 或 `--jpeg-prior-pack` 指定。

### JPEG 先验引用

工具每次运行都会自动加载随源码打包的内置先验包。还可以叠加外部先验：

```powershell
# 直接索引一个目录中的完整 JPEG（可重复指定多个目录）
py -3.11 -m recover_tool.cli batch <受损目录> `
  --output <输出目录> --audit <审计目录> `
  --jpeg-prior-library .\priors\jpeg-library

# 引用已经生成的 JSON 先验包（可重复指定多个包）
py -3.11 -m recover_tool.cli repair <受损文件> --output <输出目录> `
  --jpeg-prior-pack .\priors\public-pack.json

# 长搜索同样支持这两个参数
py -3.11 -m recover_tool.cli jpeg-long-search <受损文件> `
  --store <search.sqlite> --output <best.jpg> `
  --jpeg-prior-library .\priors\jpeg-library `
  --jpeg-prior-pack .\priors\public-pack.json
```

目录库只提取 JPEG 头部、尺寸、采样和 Huffman/量化表等结构特征，不复制完整图片内容；JSON 包由 `build-jpeg-prior-pack` 生成。外部先验用于扩大候选覆盖率，所有最终输出仍必须通过源数据验证。

## 输出

修复输出目录包含：

- 修复后的主文件（`.pdf`、`.jpg` 或 `.eml`）；
- 提取出的文本（`.txt`）；
- 从 PDF/EML 中抢救出的图片材料（按序号命名的 `.jpg`）；
- `audit.json`：类型识别、候选、验证状态和源数据范围。

批处理不会凭空补写无法由源数据证明的内容；对 JPEG 会优先保留可验证的完整候选，必要时保留可解码的局部扫描结果。

## 竞赛提交

将修复文件和材料按竞赛模板命名后，使用项目提供的结果预览/工作簿命令生成 `results.xlsx`。提交前检查工作簿引用的每个文件均存在，且图片可由标准查看器打开。

运行环境要求 Python 3.11，并安装 `requirements.txt` 中的依赖。
