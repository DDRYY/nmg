# Backlog（新想法只进这里，不进代码）

> 规则（需求方案.md 第 9 章）：开发中冒出的任何新想法写一行到此，当次不动手；
> 只在阶段边界（Phase DoD 达成后）统一处理；纳入时必须能回答"哪个 UC/NFR 用到它"。

## 待阶段边界评估

- **Behinder 内存马零落地改造**：当前 VPP 提供 aspx 源码，ASP.NET 必然动态编译，首次访问后在
  `Temporary ASP.NET Files` 留下 `.compiled` + `App_Web_*.dll`（明文含 vdir 与 key）。
  **2026-12-02 进展**：RouteBase + IHttpHandler 的 POC 已实测零缓存、官方客户端可用
  （id=-1）。待办：集成为 `BehinderRouteTemplate`、解决 id=28。
  详见 `交接-内存马零落地改造.md`、`调研-Route型内存马零落地.md`、`poc/RouteShell.cs`。
  （对应 UC：内存马隐蔽性；NFR：不落盘）

## 已砍掉（记录原因，防止反复回锅）

- （暂无）
