# sakuya_link

Transport interfaces for binding local addresses and exchanging datagrams with peers in sakuya.

**Early preview `0.1.0-alpha.2`** · Use Rust `nightly-2026-12-22`. The API may change.

## Installation

```toml
[dependencies]
sakuya_link = "0.1.0-alpha.2"
```

## Managing a binding

A driver binds a local address. The binding creates links that exchange whole messages with individual peers. Dropping the last binding handle stops acceptance and leaves existing links alive. Use `LinkBinding::end` to close those links too, and `Link::ended` to observe closure.

[API documentation](https://docs.rs/sakuya_link/0.1.0-alpha.2) · [sakuya repository](https://github.com/opengensokyonet/sakuya)

## License

Code and examples are available under [Apache-2.0](LICENSE-APACHE) or [MIT](LICENSE-MIT), at your option. Explanatory documentation is licensed under [CC BY 4.0](LICENSE-CC-BY).
