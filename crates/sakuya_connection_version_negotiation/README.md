# sakuya_connection_version_negotiation

Compatible Version Negotiation for sakuya QUIC connections (RFC 9368).

**Early preview `0.1.0-alpha.2`** · Use Rust `nightly-2026-12-22`. The API may change.

## Installation

```toml
[dependencies]
sakuya_connection_version_negotiation = "0.1.0-alpha.2"
```

## Choosing a version suite

Place `Part<VS>` first in the protocol list, in place of the v1 root. The suite determines which versions the connection can use. Start with `OnlyV1` or use the suites in `sakuya_connection_v2` to include v2.

The optional `qlog` feature adds logging support for this protocol part.

[API documentation](https://docs.rs/sakuya_connection_version_negotiation/0.1.0-alpha.2) · [sakuya repository](https://github.com/opengensokyonet/sakuya)

## License

Code and examples are available under [Apache-2.0](LICENSE-APACHE) or [MIT](LICENSE-MIT), at your option. Explanatory documentation is licensed under [CC BY 4.0](LICENSE-CC-BY).
