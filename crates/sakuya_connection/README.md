# sakuya_connection

QUIC connection state, transport driver and application handles for sakuya.

**Early preview `0.1.0-alpha.2`** · Use Rust `nightly-2026-12-22`. The API may change.

## Installation

```toml
[dependencies]
sakuya_connection = "0.1.0-alpha.2"
```

## Driving a connection

Starting a connection returns `Started` with the connection and handshake. Use `ConnectionDriver::exclusive` for direct ownership. For shared state, claim the driver with `ConnectionDriver::new` before creating a `ConnectionHandle`.

Poll the driver alongside the handshake. Dropping the driver ends the connection. The unstable `test-util` feature exposes helpers for testing packet handling and resumption.

[API documentation](https://docs.rs/sakuya_connection/0.1.0-alpha.2) · [sakuya repository](https://github.com/opengensokyonet/sakuya)

## License

Code and examples are available under [Apache-2.0](LICENSE-APACHE) or [MIT](LICENSE-MIT), at your option. Explanatory documentation is licensed under [CC BY 4.0](LICENSE-CC-BY).
