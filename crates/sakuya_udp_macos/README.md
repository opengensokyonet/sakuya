# sakuya_udp_macos

macOS network events and interface MTUs for sakuya UDP links.

**Early preview `0.1.0-alpha.2`** · Use Rust `nightly-2026-12-22`. The API may change.

## Installation

```toml
[dependencies]
sakuya_udp_macos = "0.1.0-alpha.2"
```

## Tracking interface changes

Use `open_network_events` to open a socket for kernel notifications about interface connectivity and address changes. Use `interface_mtus` to read the maximum transmission unit of each interface.

This macOS-only crate exposes no APIs on other targets. For a Tokio binding that handles the notifications, use `sakuya_udp_tokio`.

[API documentation](https://docs.rs/sakuya_udp_macos/0.1.0-alpha.2) · [sakuya repository](https://github.com/opengensokyonet/sakuya)

## License

Code and examples are available under [Apache-2.0](LICENSE-APACHE) or [MIT](LICENSE-MIT), at your option. Explanatory documentation is licensed under [CC BY 4.0](LICENSE-CC-BY).
