# sakuya_stream_reset_stream_at

Send and receive state for QUIC stream resets with a reliably delivered prefix.

**Early preview `0.1.0-alpha.2`** · Use Rust `nightly-2026-12-22`. The API may change.

## Installation

```toml
[dependencies]
sakuya_stream_reset_stream_at = "0.1.0-alpha.2"
```

## Keeping a prefix reliable

The `send` module represents a reset that commits to delivering a prefix. The `receive` module tracks how much data the reader can still expect. Enable `reset_stream_at` on `sakuya_stream_sets` to use both directions in its stream components.

The extension follows revision 11 of the reliable stream reset Internet-Draft and may change.

[API documentation](https://docs.rs/sakuya_stream_reset_stream_at/0.1.0-alpha.2) · [sakuya repository](https://github.com/opengensokyonet/sakuya)

## License

Code and examples are available under [Apache-2.0](LICENSE-APACHE) or [MIT](LICENSE-MIT), at your option. Explanatory documentation is licensed under [CC BY 4.0](LICENSE-CC-BY).
