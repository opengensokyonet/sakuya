# sakuya_stream_sets

QUIC stream senders and receivers with flow control and reset handling.

**Early preview `0.1.0-alpha.2`** · Use Rust `nightly-2026-12-22`. The API may change.

## Installation

```toml
[dependencies]
sakuya_stream_sets = "0.1.0-alpha.2"
```

## Managing one stream

Use `send::StreamSender` and `receive::StreamReceiver` for the two directions of a stream. They combine the buffers and policies in `sakuya_stream_v1` with the standard RFC 9000 resets.

Enable `reset_stream_at` to add reliable stream resets to both directions.

[API documentation](https://docs.rs/sakuya_stream_sets/0.1.0-alpha.2) · [sakuya repository](https://github.com/opengensokyonet/sakuya)

## License

Code and examples are available under [Apache-2.0](LICENSE-APACHE) or [MIT](LICENSE-MIT), at your option. Explanatory documentation is licensed under [CC BY 4.0](LICENSE-CC-BY).
