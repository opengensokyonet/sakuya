# sakuya_connection_defaults

Macros for selecting host components and extension defaults for sakuya connections.

**Early preview `0.1.0-alpha.2`** · Use Rust `nightly-2026-12-22`. The API may change.

## Installation

```toml
[dependencies]
sakuya_connection_defaults = "0.1.0-alpha.2"
```

## Reusing host choices

Use `host_choices!` to declare shared state and protocol choices once for several roles or protocol lists. Use `extension_choices!` when only the extension choices are needed.

The `datagram`, `reset_stream_at`, `grease_quic_bit` and `multipath` features provide defaults for the corresponding extensions. The protocol list determines which ones participate in a connection.

[API documentation](https://docs.rs/sakuya_connection_defaults/0.1.0-alpha.2) · [sakuya repository](https://github.com/opengensokyonet/sakuya)

## License

Code and examples are available under [Apache-2.0](LICENSE-APACHE) or [MIT](LICENSE-MIT), at your option. Explanatory documentation is licensed under [CC BY 4.0](LICENSE-CC-BY).
