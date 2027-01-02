# sakuya_connection_id_strategy_checks

Contract checks for QUIC destination connection ID strategies.

**Early preview `0.1.0-alpha.2`** · Use Rust `nightly-2026-12-22`. The API may change.

## Installation

```toml
[dev-dependencies]
sakuya_connection_id_strategy_checks = "0.1.0-alpha.2"
```

## Testing a strategy

Give each check a factory for a fresh strategy and two distinct link path identities. The factory receives the handshake connection ID, its reset token and the local active ID limit. The strategy must accept `RecordingResetTokenRegistrar`.

Run the checks in tests. Each replays a fixed sequence of events and panics with a diagnostic if the strategy violates the contract.

[API documentation](https://docs.rs/sakuya_connection_id_strategy_checks/0.1.0-alpha.2) · [sakuya repository](https://github.com/opengensokyonet/sakuya)

## License

Code and examples are available under [Apache-2.0](LICENSE-APACHE) or [MIT](LICENSE-MIT), at your option. Explanatory documentation is licensed under [CC BY 4.0](LICENSE-CC-BY).
