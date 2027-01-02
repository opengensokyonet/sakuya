# sakuya_wire_multipath

Multipath QUIC path IDs, frames, transport parameter and path abandonment errors (RFC 10069).

**Early preview `0.1.0-alpha.2`** · Use Rust `nightly-2026-12-22`. The API may change.

## Installation

```toml
[dependencies]
sakuya_wire_multipath = "0.1.0-alpha.2"
```

## Composing a multipath parser

Include `Part` in the v1 frame and transport parameter sets. Use `path_id::PathId` for the 32-bit path identifier and `transport_parameter::InitialMaxPathId` for the initial limit. The `error` module names the codes carried when a peer abandons a path.

[API documentation](https://docs.rs/sakuya_wire_multipath/0.1.0-alpha.2) · [sakuya repository](https://github.com/opengensokyonet/sakuya)

## License

Code and examples are available under [Apache-2.0](LICENSE-APACHE) or [MIT](LICENSE-MIT), at your option. Explanatory documentation is licensed under [CC BY 4.0](LICENSE-CC-BY).
