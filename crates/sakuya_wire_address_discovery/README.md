# sakuya_wire_address_discovery

QUIC OBSERVED_ADDRESS frames and the address_discovery transport parameter.

**Early preview `0.1.0-alpha.2`** · Use Rust `nightly-2026-12-22`. The API may change.

## Installation

```toml
[dependencies]
sakuya_wire_address_discovery = "0.1.0-alpha.2"
```

## Reading an observation

The `AddressDiscovery` parameter says whether an endpoint offers observations, requests them or does both. `ObservedAddressFrame` represents the IPv4 and IPv6 encodings of the address seen by the peer. Register both formats through `Part`.

The wire format follows revision 01 of the QUIC address discovery Internet-Draft and may change.

[API documentation](https://docs.rs/sakuya_wire_address_discovery/0.1.0-alpha.2) · [sakuya repository](https://github.com/opengensokyonet/sakuya)

## License

Code and examples are available under [Apache-2.0](LICENSE-APACHE) or [MIT](LICENSE-MIT), at your option. Explanatory documentation is licensed under [CC BY 4.0](LICENSE-CC-BY).
