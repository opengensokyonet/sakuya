# sakuya_wire_v1

QUIC version 1 packet headers, frames and transport parameters (RFC 9000).

**Early preview `0.1.0-alpha.2`** · Use Rust `nightly-2026-12-22`. The API may change.

## Installation

```toml
[dependencies]
sakuya_wire_v1 = "0.1.0-alpha.2"
```

## Decoding a datagram

Use the packet and header types to separate packets in a datagram. The frame and transport parameter sets can include extensions alongside the RFC 9000 types. Parameters with unclaimed IDs remain available through `Parameters::unknown`.

The unstable `test-util` feature lets tests extract the run from a single-part frame set.

[API documentation](https://docs.rs/sakuya_wire_v1/0.1.0-alpha.2) · [sakuya repository](https://github.com/opengensokyonet/sakuya)

## License

Code and examples are available under [Apache-2.0](LICENSE-APACHE) or [MIT](LICENSE-MIT), at your option. Explanatory documentation is licensed under [CC BY 4.0](LICENSE-CC-BY).
