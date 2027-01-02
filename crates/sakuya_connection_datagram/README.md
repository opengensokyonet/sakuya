# sakuya_connection_datagram

Send and receive unreliable application datagrams over QUIC (RFC 9221).

**Early preview `0.1.0-alpha.2`** · Use Rust `nightly-2026-12-22`. The API may change.

## Installation

```toml
[dependencies]
sakuya_connection_datagram = "0.1.0-alpha.2"
```

## Advertising a receive limit

The default arguments omit `max_datagram_frame_size`. Use `DatagramConnectionArgs::recommended()` to advertise 65535 bytes. Outgoing datagrams must fit the peer's limit. They preserve message boundaries and may be lost without retransmission.

Enable `qlog` for queue and frame diagnostics. The unstable `test-util` feature is for tests.

[API documentation](https://docs.rs/sakuya_connection_datagram/0.1.0-alpha.2) · [sakuya repository](https://github.com/opengensokyonet/sakuya)

## License

Code and examples are available under [Apache-2.0](LICENSE-APACHE) or [MIT](LICENSE-MIT), at your option. Explanatory documentation is licensed under [CC BY 4.0](LICENSE-CC-BY).
