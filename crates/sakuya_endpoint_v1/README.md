# sakuya_endpoint_v1

QUIC endpoint routing, address validation, Retry and Version Negotiation for sakuya.

**Early preview `0.1.0-alpha.2`** · Use Rust `nightly-2026-12-22`. The API may change.

## Installation

```toml
[dependencies]
sakuya_endpoint_v1 = "0.1.0-alpha.2"
```

## Serving multiple bindings

Give `Endpoint::new` a receiver for unmatched datagrams and run one `BindingDriver` per binding. The bindings share a routing domain. New connection attempts and Version Negotiation requests can use separate queues so a pending registration need not block new input.

The unstable `test-util` feature exposes hooks for inspecting Initial destination IDs, quota usage and route counts.

[API documentation](https://docs.rs/sakuya_endpoint_v1/0.1.0-alpha.2) · [sakuya repository](https://github.com/opengensokyonet/sakuya)

## License

Code and examples are available under [Apache-2.0](LICENSE-APACHE) or [MIT](LICENSE-MIT), at your option. Explanatory documentation is licensed under [CC BY 4.0](LICENSE-CC-BY).
