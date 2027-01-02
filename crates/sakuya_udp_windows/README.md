# sakuya_udp_windows

Safe Windows socket and network adapter APIs for sakuya UDP links.

**Early preview `0.1.0-alpha.2`** · Use Rust `nightly-2026-12-22`. The API may change.

## Installation

```toml
[dependencies]
sakuya_udp_windows = "0.1.0-alpha.2"
```

## Receiving UDP metadata

The socket wrappers expose control messages that identify the receiving interface and ECN codepoint. Adapter queries provide local addresses and MTUs, and a subscription reports changes to the host's network configuration.

The APIs require Windows 10 version 2004 or later, or Windows Server 2022 or later. The crate is empty on other targets.

[API documentation](https://docs.rs/sakuya_udp_windows/0.1.0-alpha.2) · [sakuya repository](https://github.com/opengensokyonet/sakuya)

## License

Code and examples are available under [Apache-2.0](LICENSE-APACHE) or [MIT](LICENSE-MIT), at your option. Explanatory documentation is licensed under [CC BY 4.0](LICENSE-CC-BY).
