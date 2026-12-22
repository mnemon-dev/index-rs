# Mnemon Index CLI (`@mnemon-dev/mnemon-index`)

This package installs the native `mnemon-index` standalone SQLite FTS5 & trigram session/document index engine. It supports x86-64 and ARM64 on macOS, Linux (static `musl`), and Windows with Node.js 20 or newer.

本包安装原生 `mnemon-index` 独立会话与文档全文检索引擎（SQLite FTS5 + Trigram）。支持 macOS、Linux（静态 `musl`）和 Windows 的 x86-64 与 ARM64 架构，需要 Node.js 20 或更高版本。

```bash
npm install --global @mnemon-dev/mnemon-index
mnemon-index --version
```

Run `mnemon-index update` to update an npm installation in place. Existing `index.db` stores remain intact.

通过 npm 安装后可运行 `mnemon-index update` 原地升级，现有 `index.db` 索引库保持不变。

[Documentation](https://github.com/mnemon-dev/index-rs/blob/main/docs/index-README.md) · [中文文档](https://github.com/mnemon-dev/index-rs/blob/main/docs/zh/index-README.md)
