# sakuya_udp_tokio

UDP bindings and links for sakuya on the Tokio runtime.

**Early preview `0.1.0-alpha.2`** · Use Rust `nightly-2026-12-22`. The API may change.

## Installation

```toml
[dependencies]
sakuya_udp_tokio = "0.1.0-alpha.2"
```

## Opening a UDP binding

Use `UdpLinkDriver` to bind an address, an interface or the whole host. By default the binding accepts traffic only from specified peers. Use `UdpBindingConfig::server()` to accept links from new peers as datagrams arrive.

Supported systems are Linux, macOS 15 or later, Windows 10 version 2004 or later and Windows Server 2022 or later.

[API documentation](https://docs.rs/sakuya_udp_tokio/0.1.0-alpha.2) · [sakuya repository](https://github.com/opengensokyonet/sakuya)

## License

Code and examples are available under [Apache-2.0](LICENSE-APACHE) or [MIT](LICENSE-MIT), at your option. Explanatory documentation is licensed under [CC BY 4.0](LICENSE-CC-BY).
