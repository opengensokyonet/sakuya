# sakuya_datagram_routing_v1

Route incoming UDP datagrams to candidate QUIC connections and arbitrate delivery.

**Early preview `0.1.0-alpha.2`** · Use Rust `nightly-2026-12-22`. The API may change.

## Installation

```toml
[dependencies]
sakuya_datagram_routing_v1 = "0.1.0-alpha.2"
```

## Handling competing routes

The `route` module fixes the set of candidates for each incoming datagram. Each `DatagramDeliverer` copies the datagram into its receiver's storage. The `claim` module lets receivers compete for delivery and hands off the datagram if nobody claims it.

[API documentation](https://docs.rs/sakuya_datagram_routing_v1/0.1.0-alpha.2) · [sakuya repository](https://github.com/opengensokyonet/sakuya)

## License

Code and examples are available under [Apache-2.0](LICENSE-APACHE) or [MIT](LICENSE-MIT), at your option. Explanatory documentation is licensed under [CC BY 4.0](LICENSE-CC-BY).
