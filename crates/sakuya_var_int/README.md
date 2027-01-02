# sakuya_var_int

Read and write QUIC variable-length integers in memory and on byte streams without the Rust standard library.

**Early preview `0.1.0-alpha.2`** · Use Rust `nightly-2026-12-22`. The API may change.

## Installation

```toml
[dependencies]
sakuya_var_int = "0.1.0-alpha.2"
```

## Choosing an encoding

Use `VarInt` for a value below 2⁶². The in-memory codec writes the shortest legal encoding, which takes 1, 2, 4 or 8 bytes. Use `VarIntField` when a round trip must preserve the original width. For example, a two-byte encoding of 7 remains two bytes with `codec::read_var_int_field` and `codec::write_var_int_field`.

The crate is `no_std` with no feature switches. The `codec` module works with `bytes::Buf` and `bytes::BufMut`. The `stream` module supports `nitori_io` sources and sinks that may pause between bytes.

[API documentation](https://docs.rs/sakuya_var_int/0.1.0-alpha.2) · [sakuya repository](https://github.com/opengensokyonet/sakuya)

## License

Code and examples are available under [Apache-2.0](LICENSE-APACHE) or [MIT](LICENSE-MIT), at your option. Explanatory documentation is licensed under [CC BY 4.0](LICENSE-CC-BY).
