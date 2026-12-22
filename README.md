# index-rs (`mnemon-index`)

**English** · [Quickstart](docs/index-README.md) · [中文快速上手](docs/zh/index-README.md)

`index-rs` is the standalone Rust **IndexDB** engine (`mnemon-index`). It indexes local AI agent sessions (88+ host and web-export formats) and Markdown document roots in SQLite (`index.db`), provides FTS5 and trigram full-text search, enforces bounded read-only SQL access (`sqlguard`), and verifies source citations back to raw files.

`mnemon-index` preserves full CLI, JSON output, `message_uid` / `resolve` verification, and bidirectional SQLite `index.db` compatibility with Mnemon v1.0.0.

## Install

```bash
npm install --global @mnemon-dev/mnemon-index
mnemon-index --version
```

Update an existing npm installation in place:

```bash
mnemon-index update
```

Prebuilt static archives for macOS, Linux (`musl`), and Windows (`amd64` & `arm64`) are also published on [GitHub Releases](https://github.com/mnemon-dev/index-rs/releases/latest).

## Workspace Crates

| Crate | Purpose |
|---|---|
| `crates/fileidentity` | Cross-platform file identity fingerprinting and change detection |
| `crates/sessioninput` | 88+ local coding-agent session, SQLite store, Zstandard JSONL, and web-export parsers |
| `crates/indexdb` | Unified SQLite `index.db` FTS5 + trigram storage engine, watermarks, and read-only `sqlguard` |
| `crates/mnemon-index` | Standalone `mnemon-index` CLI (`discover`, `sync`, `search`, `query`, `resolve`, `export`, `ingest`, `stores`, `status`, `archive`) |

## Build & Test

```bash
cargo build --release --bin mnemon-index
cargo test --workspace
npm test --prefix npm/cli
```

Verify the binary version:

```bash
./target/release/mnemon-index --version
```

## Documentation

- [Mnemon Index Quickstart](docs/index-README.md) ([中文](docs/zh/index-README.md))
- [Mnemon 1.x Compatibility](docs/COMPATIBILITY.md) ([中文](docs/zh/COMPATIBILITY.md))

## License

Copyright 2026 Grivn and Mnemon contributors.

Licensed under [GPL-3.0](LICENSE).
