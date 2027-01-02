# sakuya_wire_reset_stream_at

QUIC RESET_STREAM_AT frame and transport parameter for reliable stream resets.

**Early preview `0.1.0-alpha.2`** · Use Rust `nightly-2026-12-22`. The API may change.

## Installation

```toml
[dependencies]
sakuya_wire_reset_stream_at = "0.1.0-alpha.2"
```

## Validating a reliable prefix

Include `Part` in the frame and transport parameter sets to recognize `RESET_STREAM_AT` and `reset_stream_at`. The reliable size cannot exceed the final size. A violation produces `ReliableSizeError`.

The encoding follows revision 11 of the reliable stream reset Internet-Draft and may change.

[API documentation](https://docs.rs/sakuya_wire_reset_stream_at/0.1.0-alpha.2) · [sakuya repository](https://github.com/opengensokyonet/sakuya)

## License

Code and examples are available under [Apache-2.0](LICENSE-APACHE) or [MIT](LICENSE-MIT), at your option. Explanatory documentation is licensed under [CC BY 4.0](LICENSE-CC-BY).
