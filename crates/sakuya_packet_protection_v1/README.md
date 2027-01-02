# sakuya_packet_protection_v1

QUIC version 1 packet and header protection, key derivation and Retry integrity (RFC 9001).

**Early preview `0.1.0-alpha.2`** · Use Rust `nightly-2026-12-22`. The API may change.

## Installation

```toml
[dependencies]
sakuya_packet_protection_v1 = "0.1.0-alpha.2"
```

## Protecting a packet

Use `initial::InitialSecrets` for the client's initial destination connection ID. `packet_key::PacketKey` opens and seals payloads, while `header_protection` handles the protected header bits. The primitives use the cryptographic traits from `nitori_crypto`.

[API documentation](https://docs.rs/sakuya_packet_protection_v1/0.1.0-alpha.2) · [sakuya repository](https://github.com/opengensokyonet/sakuya)

## License

Code and examples are available under [Apache-2.0](LICENSE-APACHE) or [MIT](LICENSE-MIT), at your option. Explanatory documentation is licensed under [CC BY 4.0](LICENSE-CC-BY).
