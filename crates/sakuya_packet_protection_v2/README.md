# sakuya_packet_protection_v2

QUIC version 2 packet protection labels and constants for sakuya (RFC 9369).

**Early preview `0.1.0-alpha.2`** · Use Rust `nightly-2026-12-22`. The API may change.

## Installation

```toml
[dependencies]
sakuya_packet_protection_v2 = "0.1.0-alpha.2"
```

## Selecting a version

The `V2` marker supplies v2 labels and constants to the protection interfaces in `sakuya_packet_protection_v1`. For mixed traffic, use `V1OrV2Recognizer`. Its version tags convert to and from the corresponding types in `sakuya_wire_v2`.

[API documentation](https://docs.rs/sakuya_packet_protection_v2/0.1.0-alpha.2) · [sakuya repository](https://github.com/opengensokyonet/sakuya)

## License

Code and examples are available under [Apache-2.0](LICENSE-APACHE) or [MIT](LICENSE-MIT), at your option. Explanatory documentation is licensed under [CC BY 4.0](LICENSE-CC-BY).
