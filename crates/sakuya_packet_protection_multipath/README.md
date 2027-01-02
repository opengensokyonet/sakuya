# sakuya_packet_protection_multipath

Path-aware 1-RTT packet protection for Multipath QUIC (RFC 10069).

**Early preview `0.1.0-alpha.2`** · Use Rust `nightly-2026-12-22`. The API may change.

## Installation

```toml
[dependencies]
sakuya_packet_protection_multipath = "0.1.0-alpha.2"
```

## Selecting the packet number space

After multipath negotiation, each path has its own packet numbers. `MultipathKey` takes the path ID into account when protecting a 1-RTT packet. It does not implement `SingleSpacePacketKey`, so callers must supply the path context.

[API documentation](https://docs.rs/sakuya_packet_protection_multipath/0.1.0-alpha.2) · [sakuya repository](https://github.com/opengensokyonet/sakuya)

## License

Code and examples are available under [Apache-2.0](LICENSE-APACHE) or [MIT](LICENSE-MIT), at your option. Explanatory documentation is licensed under [CC BY 4.0](LICENSE-CC-BY).
