# sakuya_recovery_v1

Per-path QUIC loss recovery, congestion control, pacing and datagram size probing.

**Early preview `0.1.0-alpha.2`** · Use Rust `nightly-2026-12-22`. The API may change.

## Installation

```toml
[dependencies]
sakuya_recovery_v1 = "0.1.0-alpha.2"
```

## Choosing a controller

Each path has its own round-trip time estimate, controller, pacer and datagram size policy. `PacedNewReno` and `PacedCubic` pair a controller with a token bucket. BBRv3 supplies its own pacing. The caller supplies timing information, so simulations can drive recovery without a system clock.

[API documentation](https://docs.rs/sakuya_recovery_v1/0.1.0-alpha.2) · [sakuya repository](https://github.com/opengensokyonet/sakuya)

## License

Code and examples are available under [Apache-2.0](LICENSE-APACHE) or [MIT](LICENSE-MIT), at your option. Explanatory documentation is licensed under [CC BY 4.0](LICENSE-CC-BY).
