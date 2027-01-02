# sakuya_qlog_v1

Write QUIC connection events to a qlog JSON text sequence.

**Early preview `0.1.0-alpha.2`** · Use Rust `nightly-2026-12-22`. The API may change.

## Installation

```toml
[dependencies]
sakuya_qlog_v1 = "0.1.0-alpha.2"
```

## Recording one file per connection

Select `QlogWriter` as the event receiver and give each connection a `QlogConfig` with a directory and clock. Match the order of logging parts to the connection's protocol list. Extensions can supply their own parts through their `qlog` features.

If the directory is omitted or file creation fails, the connection continues without a log. The JSON-SEQ schema follows the qlog Internet-Drafts and may change.

[API documentation](https://docs.rs/sakuya_qlog_v1/0.1.0-alpha.2) · [sakuya repository](https://github.com/opengensokyonet/sakuya)

## License

Code and examples are available under [Apache-2.0](LICENSE-APACHE) or [MIT](LICENSE-MIT), at your option. Explanatory documentation is licensed under [CC BY 4.0](LICENSE-CC-BY).
