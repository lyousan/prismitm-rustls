# prismitm-rustls 开发与 Agent 导航

**prismitm-rustls**（`lyousan/prismitm-rustls`）是 `prismitm` 维护的 `rustls`（0.23.x）Fork，在保持上游兼容性的前提下提供纯 Rust 混合加密与浏览器 TLS 指纹镜像（PRISMITM-DFM）能力。

## 推理与汇报语言

深度推理、工具选择与中间分析使用英文；对外结论与关键步骤用简洁中文汇报。代码、标识符、路径、命令与日志摘录保持原文。

## 仓内关键结构

- `rustls/src/dfm/`：PRISMITM-DFM 核心实现——纯 Rust 混合 CryptoProvider（`ring` + `libcrux-ml-kem`）、ClientHello / 扩展顺序 / 证书压缩 / ALPS / ECH GREASE / `record_size_limit` 引擎、可选 `tokio` 异步驱动与离线测试
- `rustls/tests/dfm_tokio.rs`：`dfm` + `tokio` 离线异步集成测试
- `admin/msrv-check/`：独立下游 MSRV 校验 crate（锁住 Rust 1.71 / 1.75 兼容基线）
- `rustls/src/lib.rs` 与 `README.md`：`README.md` 由 `sh admin/pull-readme` 自动生成，改动 crate 根文档后须同步刷新，禁止手工漂移

## 验证与预检命令

> 以下构建、测试与 lint 命令由 Implementer / Fixer / 验证 Worker 执行；Coordinator 纯调度器不亲自跑全量验证。

```sh
# 1) DFM + Tokio 与 Ring + Tokio 测试
cargo test --locked -p rustls --no-default-features --features dfm,std,tls12,logging,tokio,brotli,zlib
cargo test --locked -p rustls --no-default-features --features ring,std,tls12,logging,tokio

# 2) 文档与 README 零漂移校验
RUSTDOCFLAGS="-D warnings" cargo doc --locked --no-deps --all-features -p rustls
sh admin/pull-readme && git diff --exit-code README.md

# 3) Clippy 静态检查
bash admin/clippy
```

若工作树包含 `scripts/fork-preflight.sh`，可用 `bash scripts/fork-preflight.sh` 跑完整离线预检，或用 `bash scripts/fork-preflight.sh --quick` 跳过全量测试做快速校验。

## 关键工程不变量

- **纯 Rust / 零 `aws-lc-rs` 路径**：`dfm` feature 基于 `ring` + `libcrux-ml-kem`（不引入 `aws-lc-rs` 或 CMake），须保持 `--no-default-features --features dfm,...` 与 `no_std` 构建通过。
- **上游兼容与 MSRV**：维持 workspace 全部 12 个 member、上游 Rust 1.71 / 1.75 MSRV（`dfm` 要求 Rust 1.88+）与 `README.md` 零漂移；改动上游文件时使用 `PRISMITM-DFM:` 注释清晰标注 Fork 差异边界。
- **离线测试与安全边界**：测试禁止依赖公网（仅内存与回环）；协议解析、压缩解码与扩展处理路径禁用 `unwrap`/`expect`，严格遵守内存/字节预算与 TLS alert 语义。
- **跨文件调用链检索**：本仓已建本地 `.codegraph/` 索引，优先使用 `codegraph_explore`（`projectPath` 传当前工作树根目录绝对路径）。

## jsk 工作流与交付规约

本仓已安装 `lyousan/agent-kit` 的 `.agents/skills/{jsk-spec,jsk-workflow-orca,jsk-pr}`（版本锁见 `skills-lock.json`），AGY 恢复与 Coordinator 硬护栏配置在 `.agents/hooks.json`，Codex 钩子配置在 `$CODEX_HOME/hooks.json`：

- **重要（跨仓 Issue 归口）**：`lyousan/prismitm-rustls` 已关闭 GitHub Issues，所有父票、子票、Spec、Wave 计划与执行快照统一在主仓 **`lyousan/prismitm`** 管理。在本仓运行 `checkpoint.mjs` 时必须显式传入 `--repo lyousan/prismitm`。
- **环境自检**：`node .agents/skills/jsk-workflow-orca/scripts/hook.mjs doctor`
- **执行快照 / 进度 / 非阻塞暂存**：`node .agents/skills/jsk-workflow-orca/scripts/checkpoint.mjs summary <issue> --repo lyousan/prismitm`
- **变更分布（`/jsk-pr` 与独审）**：`node .agents/skills/jsk-pr/scripts/diff-summary.mjs --base origin/main`（复审追加 `--previous <sha>`）
- **合并门禁**：`node .agents/skills/jsk-pr/scripts/merge-gate.mjs <pr-number>`
- **PR 与合入标准**：
  - 基线分支 `main`，提交遵循 Conventional Commits `<type>(<scope>): <中文摘要>`；
  - PR 正文首行写明跨仓关联（例如 `Part of lyousan/prismitm#<issue>`；仅在确需随本 PR 自动关闭主仓票时写 `Closes lyousan/prismitm#<issue>`）；
  - 合入前须具备本地测试 / 预检与远端适用 CI 绿灯证据、独立三轴审查结论，且仅在用户明确授权后执行 `gh pr merge <pr> --match-head-commit <sha>`。

## Agent skills

### Issue tracker

Issues and specs are tracked centrally in `lyousan/prismitm` via `gh`, while PRs target `lyousan/prismitm-rustls`. See `docs/agents/issue-tracker.md`.

### Triage labels

Uses the five canonical triage labels (`needs-triage`, `needs-info`, `ready-for-agent`, `ready-for-human`, `wontfix`) on `lyousan/prismitm`. See `docs/agents/triage-labels.md`.

### Domain docs

Domain glossary and ADRs live in the parent `lyousan/prismitm` repository (`GLOSSARY.md` and `docs/adr/`). See `docs/agents/domain.md`.
