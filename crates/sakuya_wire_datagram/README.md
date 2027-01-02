# sakuya_wire_datagram

QUIC DATAGRAM frame formats and the max_datagram_frame_size transport parameter (RFC 9221).

**Early preview `0.1.0-alpha.2`** · Use Rust `nightly-2026-12-22`. The API may change.

## Installation

```toml
[dependencies]
sakuya_wire_datagram = "0.1.0-alpha.2"
```

## Checking a received frame

Adding `Part` to a frame set recognizes DATAGRAM frames both with and without an explicit length. The decoder checks the encoding. The receiver must also check that it advertised support and that `DatagramFrame::encoded_len` fits its advertised limit.

[API documentation](https://docs.rs/sakuya_wire_datagram/0.1.0-alpha.2) · [sakuya repository](https://github.com/opengensokyonet/sakuya)

## License

Code and examples are available under [Apache-2.0](LICENSE-APACHE) or [MIT](LICENSE-MIT), at your option. Explanatory documentation is licensed under [CC BY 4.0](LICENSE-CC-BY).
