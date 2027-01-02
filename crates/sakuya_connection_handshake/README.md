# sakuya_connection_handshake

Client and server TLS handshakes for sakuya QUIC connections using kasen.

**Early preview `0.1.0-alpha.2`** · Use Rust `nightly-2026-12-22`. The API may change.

## Installation

```toml
[dependencies]
sakuya_connection_handshake = "0.1.0-alpha.2"
```

## Running TLS alongside QUIC

Use `connection_io` to give a kasen handshake access to the connection. The handshake owns TLS state while the connection transports CRYPTO data. A server can inspect the ClientHello through `first_flight` before sending a response.

Clients that want 0-RTT need both a ticket that permits it and an explicit opt-in through `ClientHandshakeSettings::early_data`.

[API documentation](https://docs.rs/sakuya_connection_handshake/0.1.0-alpha.2) · [sakuya repository](https://github.com/opengensokyonet/sakuya)

## License

Code and examples are available under [Apache-2.0](LICENSE-APACHE) or [MIT](LICENSE-MIT), at your option. Explanatory documentation is licensed under [CC BY 4.0](LICENSE-CC-BY).
