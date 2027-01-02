# sakuya_wire

Version-independent QUIC headers, connection IDs and Version Negotiation packets (RFC 8999).

**Early preview `0.1.0-alpha.2`** · Use Rust `nightly-2026-12-22`. The API may change.

## Installation

```toml
[dependencies]
sakuya_wire = "0.1.0-alpha.2"
```

## Reading an unfamiliar packet

Start with the version-independent header to identify the version and raw connection IDs. A Version Negotiation packet can be interpreted here. For a v1 packet, continue with `sakuya_wire_v1` to read the rest of the header.

The `parts` module also supplies the composition machinery used by version-specific frame and parameter sets.

[API documentation](https://docs.rs/sakuya_wire/0.1.0-alpha.2) · [sakuya repository](https://github.com/opengensokyonet/sakuya)

## License

Code and examples are available under [Apache-2.0](LICENSE-APACHE) or [MIT](LICENSE-MIT), at your option. Explanatory documentation is licensed under [CC BY 4.0](LICENSE-CC-BY).
