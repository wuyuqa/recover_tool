# 离线 JPEG 结构先验包设计

## 目标

在不联网、不依赖文件名、也不回填 reference 图像内容的前提下，让修复器能够从训练参考集和许可明确的公开 JPEG 语料中学习可迁移的 JPEG 编码结构先验。该先验用于缩小缺失 SOF、SOS 或 DHT 时的候选空间，并以受损文件保留的熵流为唯一内容证据。重点验收对象为训练样本 23 与 46。

## 范围与边界

- 比赛运行时完全离线；公开语料只在开发机的显式构建阶段使用。
- 训练 reference 可构建为先验包并随工具使用。它不保存样本 ID 到输出的映射，也不按路径或文件名选择候选。
- 先验只提供 JPEG 结构：DQT、DHT、SOF、SOS、采样方式、扫描签名、尺寸桶、压缩密度和来源统计。
- 先验不得提供熵编码扫描数据、完整 JPEG 字节流，或任何像素/系数内容回填。
- 输出候选必须由受损源自身熵流解码；允许删除区间的重同步，但重同步两端的已保留熵数据都必须独立验证。不得合成 MCU、不得把先验熵数据拼接到输出。
- 默认没有 prior-pack 时，现有 source-only 恢复行为与结果不变。

## 先验包格式

一个 prior-pack 是一个目录，包含可读 JSON manifest 和结构记录。结构记录以规范化字节编码保存，按 SHA-256 去重；不包含原图文件或 scan entropy。

每条记录包含：

- `id`：结构记录的稳定 SHA-256 标识；
- `origin`：`training_reference`、`public_corpus` 或 `user_library`；
- `license`：来源许可标识或用户声明；
- `dqt_fingerprint` 与可见 AC0 指纹；
- 基线/渐进 frame 类型、分量采样因子、SOF 尺寸及尺寸桶；
- DHT 表载荷、SOS 扫描描述及不含熵数据的完整 header 模板；
- `occurrences`：相同结构出现次数，用于稳定排序；
- `provenance`：包级来源名称、版本和构建时间。

构建器只接受用户显式给出的输入目录。它递归解析 `.jpg` / `.jpeg`，忽略损坏或不完整文件，移除 APP/COM 等非解码必需元数据，并拒绝将任意 entropy scan 记入索引。

## 候选选择与验证

恢复器根据受损文件当前可见的 DQT、AC0、frame/scan 残片和编码类型查询先验包。候选按如下证据排序：

1. 所有可见 DQT 和 AC0 表精确相同；
2. 可见 frame/scan 片段、采样因子和 JPEG 类型一致；
3. 对缺失几何信息，只把 source 熵流可支持的 MCU 网格作为硬约束，尺寸桶与出现频率只作排序；
4. source entropy 的前缀、每个可重同步后缀分别由对应 DHT/SOS 成功解码，且无 synthetic MCU；
5. 对相同验证等级，优先使用来源更多、结构更常见的记录，并保留多个可区分候选给现有排序器。

审计结果必须列出 prior-pack ID、record ID、origin、许可证、匹配字段、受损熵流验证区间和拒绝原因。不能因 prior 命中而将候选标为“内容已验证”。

## 命令行与可重复性

新增显式的离线构建命令，把训练 reference 或下载后公开语料编译为 prior-pack。修复和门禁通过 repeatable `--jpeg-prior-pack PATH` 加载。既有 `--jpeg-prior-library` 保持兼容，但转化为一次性内存结构索引，并在审计中标记为 `user_library`。

公共语料以独立安装说明提供：下载、校验 SHA-256、许可记录、构建 prior-pack。提交/比赛只携带生成后的不含图像内容的包；运行期间不访问网络。

## 验收与测试

- 单元测试验证 pack 构建不会写出 scan entropy 或原始 JPEG；相同结构可去重并累计 occurrence。
- 单元测试验证只有可见 DQT/AC0/拓扑相容的记录会被查询到，origin 不参与匹配。
- 端到端 JPEG 测试验证无 pack 的路径不变，加载 pack 后候选审计可追溯，且候选字节不含先验 scan payload。
- 23/46 专项对照分别运行：无先验、训练结构先验包、公开结构先验包。报告官方同口径图像匹配率、修复可加载性、候选数和运行时间。
- 先验包不得让 gate 的 source/reference isolation 检查失效：gate 不自动发现或加载 `reference`；只有用户显式传入的 prior-pack 才可被使用。

## 非目标

- 不实现 same-content completion、像素补画、图库检索按相似图替换，或任何将完整 reference scan 数据注入输出的能力。
- 本阶段不承诺公开语料必然覆盖 23/46 的专有 Huffman 表；它提高结构候选命中和通用性，23/46 的提升仍以受损熵流验证为准。
