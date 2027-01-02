# sakuya_connection_grease_quic_bit

QUIC Bit greasing for sakuya v1 and v2 connections (RFC 9287).

**Early preview `0.1.0-alpha.2`** · Use Rust `nightly-2026-12-22`. The API may change.

## Installation

```toml
[dependencies]
sakuya_connection_grease_quic_bit = "0.1.0-alpha.2"
```

## Accepting a clear QUIC Bit

Enable reception of a clear bit on the binding before advertising support with `GreaseQuicBitConnectionArgs::enabled()`. The default arguments omit the parameter. The client waits for validated parameters from the current handshake before greasing.

The optional `qlog` feature adds diagnostics for this extension.

[API documentation](https://docs.rs/sakuya_connection_grease_quic_bit/0.1.0-alpha.2) · [sakuya repository](https://github.com/opengensokyonet/sakuya)

## License

Code and examples are available under [Apache-2.0](LICENSE-APACHE) or [MIT](LICENSE-MIT), at your option. Explanatory documentation is licensed under [CC BY 4.0](LICENSE-CC-BY).
