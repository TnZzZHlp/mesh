# AGENTS.md

Guidelines for agentic coding agents working in this repository.

## Project Overview

Mesh VPN implementation in Rust using QUIC transport, Ed25519 cryptography,
and gossip protocol for peer discovery.

## Build, Lint, Test Commands

```bash
cargo build                    # Build
cargo build --release          # Build release
cargo fmt                      # Format code (REQUIRED before commits)
cargo clippy -- -D warnings    # Lint (REQUIRED - warnings as errors)
cargo test                     # Run all tests
cargo test test_name           # Run single test by name
cargo test --test config_test test_name  # Run single test from specific file
cargo test --test-threads=1    # Run tests sequentially
```

## Pre-commit Checklist

```bash
cargo fmt && cargo clippy -- -D warnings && cargo test
```

## Dependency Management

When adding new dependencies:
```bash
cargo add <package-name>           # Add dependency (uses latest version)
cargo add <package-name> --features <features>  # Add with features
```

**IMPORTANT**: Always use `cargo add` to add dependencies. This ensures the
latest version is used and Cargo.toml is properly updated. Do NOT manually
edit Cargo.toml dependencies section unless absolutely necessary.

## Code Style

### Comments

DO NOT add ANY comments in code unless explicitly requested by the user.

### Imports

Group imports in order, separated by blank lines:
1. Standard library
2. External crates
3. Local modules

Within each group, sort alphabetically.

```rust
use std::net::IpAddr;
use std::path::Path;
use std::str::FromStr;

use anyhow::{bail, Context, Result};
use ipnet::IpNet;
use serde::Deserialize;

use crate::other_module::Type;
```

### Formatting

- Use `cargo fmt` - no custom formatting rules
- Maximum line width: 100 characters (default)
- Indent with 4 spaces

### Types

- Use `Result<T>` from `anyhow` for fallible functions
- Use `IpAddr` for IP addresses (supports IPv4 and IPv6)
- Use `IpNet` from `ipnet` crate for CIDR networks
- Use `Bytes` from `bytes` crate for network data

### Naming Conventions

- Structs: PascalCase (e.g., `InterfaceConfig`, `PeerConfig`, `KeyPair`)
- Functions: snake_case (e.g., `parse_address`, `from_file`)
- Constants: SCREAMING_SNAKE_CASE (e.g., `DEFAULT_PORT`, `ED25519_OID`)
- Module names: snake_case (e.g., `config`, `crypto`)
- Test functions: `test_<function>_<scenario>` (e.g., `test_parse_valid_config`)

### Error Handling

Use `anyhow` crate with `.context()` for error messages:

```rust
use anyhow::{bail, Context, Result};

pub fn parse(path: &Path) -> Result<Self> {
    let content = std::fs::read_to_string(path)
        .with_context(|| format!("failed to read config file: {:?}", path))?;
    serde_json::from_str(&content)
        .context("failed to parse config JSON")
}

pub fn validate(&self) -> Result<()> {
    if self.prefix > 32 {
        bail!("prefix {} exceeds maximum 32", self.prefix);
    }
    Ok(())
}
```

### Struct Visibility

- Public structs for API: `pub struct Config`
- Public fields when needed: `pub address: String`
- Use `#[serde(default)]` for optional fields with defaults

### Async Code

- Use `tokio` runtime for async operations
- Entry point: `#[tokio::main]` for binaries
- Test functions: `#[tokio::test]` for async tests

## Project Structure

```
src/
├── lib.rs          # Library entry point, exports public API
├── config.rs       # Configuration parsing
├── crypto.rs       # Cryptographic operations (Ed25519, certificates)
├── main.rs         # Binary entry point
tests/
├── config_test.rs  # Integration tests for config module
├── crypto_test.rs  # Integration tests for crypto module
```

## Module Organization

1. Create `src/module_name.rs` for new modules
2. Add `pub mod module_name;` in `src/lib.rs`
3. Export public types: `pub use module_name::{TypeA, TypeB};`
4. Create `tests/module_name_test.rs` for integration tests
5. Import in tests: `use mesh::module_name::TypeName;`

## Testing

- Integration tests: `tests/` directory
- Import: `use mesh::module_name::TypeName;`
- Naming: `test_<function>_<scenario>` (e.g., `test_parse_valid_config`)
- Unit tests can be in same file with `#[cfg(test)] mod tests { }`

## Key Dependencies

| Crate | Purpose |
|-------|---------|
| `anyhow` | Error handling with context |
| `serde` / `serde_json` | JSON serialization |
| `ipnet` | IP network/CIDR handling |
| `ed25519-dalek` | Ed25519 cryptography |
| `quinn` | QUIC protocol implementation |
| `tokio` | Async runtime |
| `tracing` | Logging and diagnostics |
| `base64` | Base64 encoding/decoding |
| `rcgen` | Certificate generation |
| `rustls` | TLS implementation |

## Defaults

- `listen_port`: 30003 (not 9000)
- Configuration format: JSON

## Git Commit Guidelines

1. Run pre-commit checklist before committing
2. Write clear commit messages describing what changed and why
3. Do NOT commit changes unless explicitly asked by the user