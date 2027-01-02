# sakuya_connection_migration

Client migration to a QUIC server's preferred address.

**Early preview `0.1.0-alpha.2`** · Use Rust `nightly-2026-12-22`. The API may change.

## Installation

```toml
[dependencies]
sakuya_connection_migration = "0.1.0-alpha.2"
```

## Trying a preferred address

Poll `migrate_to_preferred_address` alongside the client driver after handshake confirmation. The default search skips loopback addresses. Use `migrate_to_preferred_address_with` to choose candidates yourself.

`MigrationStatus::Submitted` supplies a probe to follow validation. The connection decides when to switch.

[API documentation](https://docs.rs/sakuya_connection_migration/0.1.0-alpha.2) · [sakuya repository](https://github.com/opengensokyonet/sakuya)

## License

Code and examples are available under [Apache-2.0](LICENSE-APACHE) or [MIT](LICENSE-MIT), at your option. Explanatory documentation is licensed under [CC BY 4.0](LICENSE-CC-BY).
