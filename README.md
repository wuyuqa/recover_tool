# Recover Tool 1.0

离线受损文件识别、错误定位与修复工具。当前支持 `JPEG`、`PDF`、`EML` 和 `UNKNOWN` 四类输出决策。

## 当前状态（2026-08-03）

- 类型识别已经稳定：赛前训练数据集官方类型分 `100 / 100`
- 当前官方总分：`484.2997648161676 / 800`
  - `type_score = 100.0`
  - `repair_score = 70.0`
  - `content_score = 314.29976481616757 / 600`
- 与 `reference` 字节完全一致：`18 / 60`
- 成功产出恢复文件：`50 / 60`
- 未产出样本：`03, 08, 22, 23, 41, 46, 50, 52, 53, 56`
- 官方总分仍失败的样本：`03, 06, 08, 10, 16, 22, 23, 27, 31, 32, 33, 37, 39, 41, 42, 46, 50, 52, 53, 54, 55, 56`

结论很明确：第一阶段“类型识别”已经到位，当前短板在第二、三阶段，也就是“错误定位后的修复策略覆盖”和“修复结果与 reference 的保真度”。

## 推荐运行方式

当前仓库在本机已经验证通过的运行方式是：

1. 使用 `conda` 环境 `py310`
2. 不做 `pip install -e .`
3. 直接从仓库根目录运行源码，并设置 `PYTHONPATH=src;.`

原因：

- `pyproject.toml` 当前声明 `requires-python = "==3.11.*"`
- 但本机实际稳定跑通门禁和训练评估的环境是 `py310`
- 因此在这个环境里执行 `pip install -e .` 会因为 Python 版本元数据检查失败

推荐命令：

```powershell
conda activate py310
$env:PYTHONPATH = 'src;.'
python -m recover_tool.cli --version
```

如果不想切换环境，也可以直接一条命令运行：

```powershell
$env:PYTHONPATH = 'src;.'
conda run -n py310 python -m recover_tool.cli --version
```

如果你单独准备了 Python 3.11 环境，再考虑：

```powershell
python -m pip install -e .
```

## 快速开始

下面所有命令默认都在仓库根目录执行。

### 1. 只做类型识别与审计

```powershell
$env:PYTHONPATH = 'src;.'
conda run -n py310 python -m recover_tool.cli inspect '.\赛前训练数据集\damaged\01_12'
```

输出是一行 JSON，包含：

- `selected`：判定类型
- `state`：判定状态
- `scores`：各格式得分
- `evidence` / `conflicts`：正反证据
- `source_sha256`：输入文件哈希

### 2. 恢复单个文件

```powershell
$env:PYTHONPATH = 'src;.'
conda run -n py310 python -m recover_tool.cli repair '.\赛前训练数据集\damaged\01_12' --output '.artifacts\single-output'
```

常用参数：

- `--timeout`：单文件时限，默认 `300`；可按运行环境显式调整
- `--max-bytes`：最大输入大小
- `--max-candidates`：最大候选修复数，默认 `3`

退出码：

- `0`：生成了恢复文件
- `1`：没有生成可发布输出

### 3. 批量处理目录

```powershell
$env:PYTHONPATH = 'src;.'
conda run -n py310 python -m recover_tool.cli batch '.\赛前训练数据集\damaged' --output '.artifacts\training-run\recover' --audit '.artifacts\training-run\audit'
```

常用参数：

- `--workers`：并行 worker 数
- `--timeout`：单文件时限
- `--batch-seconds`：整批时限
- `--max-candidates`：每个文件最多验证的候选数

输出目录会根据最终判定类型生成 `.jpg`、`.pdf`、`.eml` 文件；审计目录会生成对应 `.audit.json`。

## 赛前训练数据集评估

### 官方评分门禁

```powershell
$env:PYTHONPATH = 'src;.'
conda run -n py310 python -m recover_tool.evaluation.gate --root '.\赛前训练数据集' --report '.artifacts\training-gate-current.json'
```

最新报告文件：

- `.artifacts/training-gate-current.json`

### P0 开发门禁（official-style）

```powershell
$env:PYTHONPATH = 'src;.'
conda run -n py310 python -m recover_tool.evaluation.gate --root '.\赛前训练数据集' --report '.\.artifacts\p0-gate.json'
```

`.artifacts/p0-gate.json` 是仅供开发使用的本地报告，主要字段如下：

- `passed`：全部开发门禁是否同时满足。
- `counts`：训练、合成留出、负样本和难度分组的样本数量。
- `metrics`：识别召回、误报、修复结构率、名称随机化和运行时隔离等度量。
- `official_scores`：类型、修复、文本、图像、内容和技术总分字段。
- `gates`：每项门禁的通过状态与失败样本列表。
- `files`：每个输入的检测、恢复和内容评估明细。
- `threshold_config` / `calibration`：本次评估使用的判定阈值和开发校准配置。

`reference` 仅可用于开发评估；正式运行目录不得包含 `reference`，运行时恢复流程也不得读取它。

### 与 reference 做输出对照

```powershell
$env:PYTHONPATH = 'src;.'
conda run -n py310 python .artifacts/compare_training_outputs.py
```

最新对照摘要：

- `.artifacts/training-compare-current/summary.json`

## 当前已知问题

### 1. EML 修复仍然偏保守

这是当前最大的扣分来源。

现象：

- 有些样本只生成 `source_passthrough`
- 有些样本虽然能打开，但损坏头部被保留成正文
- 结果是“结构可读，但与 reference 差很多”

典型问题类型：

- `eml.missing_header_body_separator`
- `eml.header_run_after_separator`
- `eml.unlabelled_encoded_body`
- `eml.base64_content_gap`

根因：

- 当前策略更偏向“保留原始字节、避免误修”
- 对损坏 `Content-Type` / `Content-Transfer-Encoding` / MIME 分隔边界的重建还不够强

### 2. PDF hard 样本经常没有候选输出

现象：

- 类型识别正确
- 但 `candidate_count = 0`
- 最终没有恢复文件

典型问题类型：

- `missing_xref`
- `missing_catalog`
- `unmatched_stream`
- `impossible_object`

根因：

- 当前 `canonical_pdf_reconstruction` 依赖可解析的页对象图
- 一旦对象图、页树、目录结构缺失过多，就直接放弃生成候选

### 3. JPEG hard 样本覆盖不够

现象：

- 简单和中等样本效果还可以
- 困难样本遇到复杂段长错位、缺表、段内破损时经常没有候选

典型问题类型：

- `jpeg.segment_length_mismatch`
- `jpeg.missing_huffman_table_reference`

根因：

- 当前候选生成主要覆盖：
  - SOI/EOI 精确补齐
  - 少量缺失字节插入
  - 一部分可推断的段长度修复
- 对更深层的段同步、表恢复、熵段保真封装还不够

## 当前优先级

如果继续朝“训练集 100%”推进，优先顺序应该是：

1. 先补 EML 修复
2. 再补 JPEG hard repair
3. 最后补 PDF hard reconstruction

原因：

- 当前失败样本里 `EML` 最多
- JPEG/PDF 的 hard 样本更多是“无候选”，需要新增策略
- EML 则是“有些能打开但离 reference 很远”，修复收益会更直接

## 运行时约束

工具运行时只允许依赖：

- 输入文件本身的字节
- 由输入字节解析得到的内部结构

工具不会在运行时使用：

- 文件名
- 路径
- 样本编号
- 训练集标签
- `reference`
- 哈希映射
- 数据集顺序
- 人工硬编码答案

`reference` 仅用于本地评估，不进入恢复主流程。

## 已验证的回归检查

```powershell
$env:PYTHONPATH = 'src;.'
conda run -n py310 python -m pytest tests/integration/test_training_dataset.py -q
```

当前结果：

- `6 passed`

注意：这个集成测试只说明评估脚本和基本门禁逻辑可运行，不等于官方总分已经通过。

## 项目结构

```text
src/recover_tool/
  cli.py
  pipeline.py
  core/
  detection/
  formats/jpeg/
  formats/pdf/
  formats/eml/
  evaluation/
tests/
docs/
.artifacts/
```

## 注意事项

- 不会原地修改输入文件
- 输出发布走原子写入
- `.audit.json` 是调试和审计核心文件，排查问题优先看它
- 当前 README 反映的是 2026-08-03 这轮实测状态，不是目标状态
