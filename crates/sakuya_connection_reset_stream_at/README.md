# sakuya_connection_reset_stream_at

Negotiate and use RESET_STREAM_AT for reliable stream resets on QUIC connections.

**Early preview `0.1.0-alpha.2`** · Use Rust `nightly-2026-12-22`. The API may change.

## Installation

```toml
[dependencies]
sakuya_connection_reset_stream_at = "0.1.0-alpha.2"
```

## Advertising reliable resets

The default `ResetStreamAtConnectionArgs` omits the transport parameter. Configure it to advertise support and use `LocalResetStreamAt` to inspect the local advertisement. A confirmed reset distinguishes an ordinary reset from a reliable reset with a zero-length prefix.

Enable `qlog` for diagnostics. The extension follows revision 11 of the reliable stream reset Internet-Draft and may change.

[API documentation](https://docs.rs/sakuya_connection_reset_stream_at/0.1.0-alpha.2) · [sakuya repository](https://github.com/opengensokyonet/sakuya)

## License

Code and examples are available under [Apache-2.0](LICENSE-APACHE) or [MIT](LICENSE-MIT), at your option. Explanatory documentation is licensed under [CC BY 4.0](LICENSE-CC-BY).
