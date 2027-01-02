# sakuya_connection_address_discovery

Discover peer-observed addresses on QUIC connections with OBSERVED_ADDRESS.

**Early preview `0.1.0-alpha.2`** · Use Rust `nightly-2026-12-22`. The API may change.

## Installation

```toml
[dependencies]
sakuya_connection_address_discovery = "0.1.0-alpha.2"
```

## Learning an external address

Configure `AddressDiscoveryConnectionArgs` to send observations, receive them or do both. For example, a client behind a NAT can learn the source address its server sees. Each report travels on the link path it describes.

This extension follows revision 01 of the QUIC address discovery Internet-Draft and may change.

[API documentation](https://docs.rs/sakuya_connection_address_discovery/0.1.0-alpha.2) · [sakuya repository](https://github.com/opengensokyonet/sakuya)

## License

Code and examples are available under [Apache-2.0](LICENSE-APACHE) or [MIT](LICENSE-MIT), at your option. Explanatory documentation is licensed under [CC BY 4.0](LICENSE-CC-BY).
