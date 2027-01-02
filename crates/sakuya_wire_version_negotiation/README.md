# sakuya_wire_version_negotiation

QUIC version_information transport parameter and VERSION_NEGOTIATION_ERROR code (RFC 9368).

**Early preview `0.1.0-alpha.2`** · Use Rust `nightly-2026-12-22`. The API may change.

## Installation

```toml
[dependencies]
sakuya_wire_version_negotiation = "0.1.0-alpha.2"
```

## Registering version information

Include `Part` in the transport parameter set to decode parameter `0x11` as `VersionInformation`. Without this part, the decoder keeps it as an unknown parameter. For the negotiation logic, use `sakuya_connection_version_negotiation`.

[API documentation](https://docs.rs/sakuya_wire_version_negotiation/0.1.0-alpha.2) · [sakuya repository](https://github.com/opengensokyonet/sakuya)

## License

Code and examples are available under [Apache-2.0](LICENSE-APACHE) or [MIT](LICENSE-MIT), at your option. Explanatory documentation is licensed under [CC BY 4.0](LICENSE-CC-BY).
