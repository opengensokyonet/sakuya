# sakuya_connection_multipath

Path management and per-path packet tracking for Multipath QUIC connections (RFC 10069).

**Early preview `0.1.0-alpha.2`** · Use Rust `nightly-2026-12-22`. The API may change.

## Installation

```toml
[dependencies]
sakuya_connection_multipath = "0.1.0-alpha.2"
```

## Adding a path

Path ID zero identifies the initial logical path. After negotiation, claim an additional path through the connection handle and supply a link for validation. Each added path has its own application packet numbers and connection ID sequences.

Use `paths` for read-only views of the path table. Enable `qlog` to record multipath events.

[API documentation](https://docs.rs/sakuya_connection_multipath/0.1.0-alpha.2) · [sakuya repository](https://github.com/opengensokyonet/sakuya)

## License

Code and examples are available under [Apache-2.0](LICENSE-APACHE) or [MIT](LICENSE-MIT), at your option. Explanatory documentation is licensed under [CC BY 4.0](LICENSE-CC-BY).
