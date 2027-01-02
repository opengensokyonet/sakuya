# sakuya_stream_v1

Buffer, flow control and termination interfaces for sending and receiving QUIC streams.

**Early preview `0.1.0-alpha.2`** · Use Rust `nightly-2026-12-22`. The API may change.

## Installation

```toml
[dependencies]
sakuya_stream_v1 = "0.1.0-alpha.2"
```

## Choosing stream components

A sender reserves connection credit, buffers bytes by stream offset and applies flow control and termination policies. Receivers can use different storage through `StreamReceiveBuffer`. Use `sakuya_stream_sets` for the sender and receiver that combine these components.

The unstable `test-util` feature provides recording policies and helpers for stream tests.

[API documentation](https://docs.rs/sakuya_stream_v1/0.1.0-alpha.2) · [sakuya repository](https://github.com/opengensokyonet/sakuya)

## License

Code and examples are available under [Apache-2.0](LICENSE-APACHE) or [MIT](LICENSE-MIT), at your option. Explanatory documentation is licensed under [CC BY 4.0](LICENSE-CC-BY).
