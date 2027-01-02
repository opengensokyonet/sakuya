# sakuya_wire_grease_quic_bit

QUIC grease_quic_bit transport parameter (RFC 9287).

**Early preview `0.1.0-alpha.2`** · Use Rust `nightly-2026-12-22`. The API may change.

## Installation

```toml
[dependencies]
sakuya_wire_grease_quic_bit = "0.1.0-alpha.2"
```

## Advertising support

Include `Part` in the transport parameter set to recognize the empty `GreaseQuicBit` parameter. It signals that the sender accepts either value of the QUIC Bit. Remembering the parameter for 0-RTT does not authorize clearing the bit on a new connection.

[API documentation](https://docs.rs/sakuya_wire_grease_quic_bit/0.1.0-alpha.2) · [sakuya repository](https://github.com/opengensokyonet/sakuya)

## License

Code and examples are available under [Apache-2.0](LICENSE-APACHE) or [MIT](LICENSE-MIT), at your option. Explanatory documentation is licensed under [CC BY 4.0](LICENSE-CC-BY).
