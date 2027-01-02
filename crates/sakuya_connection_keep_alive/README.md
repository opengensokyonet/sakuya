# sakuya_connection_keep_alive

Request periodic PINGs on active QUIC paths to prevent idle timeout.

**Early preview `0.1.0-alpha.2`** · Use Rust `nightly-2026-12-22`. The API may change.

## Installation

```toml
[dependencies]
sakuya_connection_keep_alive = "0.1.0-alpha.2"
```

## Managing idle periods

Run the `keep_alive` future alongside the connection driver with a nonzero `KeepAliveInterval`. It requests a PING on each active path so acknowledgments can keep the connection active while the application is silent. Drop the future to stop the requests. No extra protocol part is needed.

[API documentation](https://docs.rs/sakuya_connection_keep_alive/0.1.0-alpha.2) · [sakuya repository](https://github.com/opengensokyonet/sakuya)

## License

Code and examples are available under [Apache-2.0](LICENSE-APACHE) or [MIT](LICENSE-MIT), at your option. Explanatory documentation is licensed under [CC BY 4.0](LICENSE-CC-BY).
