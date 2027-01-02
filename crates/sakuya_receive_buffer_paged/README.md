# sakuya_receive_buffer_paged

Paged reassembly for QUIC stream and CRYPTO data in sakuya.

**Early preview `0.1.0-alpha.2`** · Use Rust `nightly-2026-12-22`. The API may change.

## Installation

```toml
[dependencies]
sakuya_receive_buffer_paged = "0.1.0-alpha.2"
```

## Bounding retained storage

The default `PagedReceiveBuffer` copies incoming bytes into 16 KiB pages aligned to stream offsets. A small fragment can then wait for a gap to close without keeping its entire input datagram alive.

For custom storage, `ReassemblyReceiveBuffer` wraps a `ReassemblyBuffer` and tracks the accounted end, final size and destruction state.

[API documentation](https://docs.rs/sakuya_receive_buffer_paged/0.1.0-alpha.2) · [sakuya repository](https://github.com/opengensokyonet/sakuya)

## License

Code and examples are available under [Apache-2.0](LICENSE-APACHE) or [MIT](LICENSE-MIT), at your option. Explanatory documentation is licensed under [CC BY 4.0](LICENSE-CC-BY).
