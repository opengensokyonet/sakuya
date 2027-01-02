# sakuya_connection_v2

QUIC v2 and compatible v1/v2 negotiation suites for sakuya connections (RFC 9369).

**Early preview `0.1.0-alpha.2`** · Use Rust `nightly-2026-12-22`. The API may change.

## Installation

```toml
[dependencies]
sakuya_connection_v2 = "0.1.0-alpha.2"
```

## Selecting a protocol root

Start the connection's protocol list with `OnlyV2Part` for v2-only connections or `CompatibleV1V2Part` to negotiate between v1 and v2. Both use the negotiation machinery from `sakuya_connection_version_negotiation`.

Enable `qlog` for the matching `OnlyV2QlogPart` and `CompatibleV1V2QlogPart` aliases.

[API documentation](https://docs.rs/sakuya_connection_v2/0.1.0-alpha.2) · [sakuya repository](https://github.com/opengensokyonet/sakuya)

## License

Code and examples are available under [Apache-2.0](LICENSE-APACHE) or [MIT](LICENSE-MIT), at your option. Explanatory documentation is licensed under [CC BY 4.0](LICENSE-CC-BY).
