# sakuya_wire_v2

QUIC version 2 long headers and shared v1/v2 header recognition (RFC 9369).

**Early preview `0.1.0-alpha.2`** · Use Rust `nightly-2026-12-22`. The API may change.

## Installation

```toml
[dependencies]
sakuya_wire_v2 = "0.1.0-alpha.2"
```

## Recognizing long headers

Use `V2` for the v2 packet type bits or `V1OrV2Recognizer` to parse both versions with one reader. Both versions share the short headers, frames and transport parameters in `sakuya_wire_v1`. Packet protection constants live in `sakuya_packet_protection_v2`.

[API documentation](https://docs.rs/sakuya_wire_v2/0.1.0-alpha.2) · [sakuya repository](https://github.com/opengensokyonet/sakuya)

## License

Code and examples are available under [Apache-2.0](LICENSE-APACHE) or [MIT](LICENSE-MIT), at your option. Explanatory documentation is licensed under [CC BY 4.0](LICENSE-CC-BY).
