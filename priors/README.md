# RecoverTool 离线先验包

本目录保存可审计、可离线使用的结构先验。先验只描述通用文件结构和候选约束，不包含竞赛 reference 的正文、图片或其他 payload，因此不会把某个样本内容硬编码进修复结果。

## 当前包

`jpeg/default-jpeg-structural-priors.json` 是 JPEG 结构先验包，运行时已随 `recover_tool` 内置并默认加载。主目录这份副本用于查看、备份和显式传参；两份文件应保持 SHA-256 一致。

显式使用外部副本：

```powershell
py -3.11 -m recover_tool.cli repair .\input\damaged-file `
  --output .\recover `
  --jpeg-prior-pack .\priors\jpeg\default-jpeg-structural-priors.json
```

先验包不保证能够恢复源内已经彻底删除的字节；它的作用是扩大合法 SOF/SOS/DHT、采样拓扑和尺寸候选，并帮助候选排序。

