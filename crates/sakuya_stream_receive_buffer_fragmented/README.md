# sakuya_stream_receive_buffer_fragmented

A QUIC stream receive buffer that stores non-overlapping fragments by offset.

**Early preview `0.1.0-alpha.2`** · Use Rust `nightly-2026-12-22`. The API may change.

## Installation

```toml
[dependencies]
sakuya_stream_receive_buffer_fragmented = "0.1.0-alpha.2"
```

## Storing out-of-order data

Use `FragmentedStreamReceiveBuffer` where `sakuya_stream_v1` expects a `StreamReceiveBuffer`. It indexes fragments in a `BTreeMap` by stream offset. For storage that copies bytes into fixed-size pages, see `sakuya_receive_buffer_paged`.

[API documentation](https://docs.rs/sakuya_stream_receive_buffer_fragmented/0.1.0-alpha.2) · [sakuya repository](https://github.com/opengensokyonet/sakuya)

## License

Code and examples are available under [Apache-2.0](LICENSE-APACHE) or [MIT](LICENSE-MIT), at your option. Explanatory documentation is licensed under [CC BY 4.0](LICENSE-CC-BY).
