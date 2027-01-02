# sakuya_sync_std

Standard library synchronization for sharing sakuya connections and endpoints across threads.

**Early preview `0.1.0-alpha.2`** · Use Rust `nightly-2026-12-22`. The API may change.

## Installation

```toml
[dependencies]
sakuya_sync_std = "0.1.0-alpha.2"
```

## Sharing transport state

Choose `MutexSharedConnection` when a handle and its connection driver run on different threads. Each operation or poll locks the same connection. For an endpoint, `endpoint::LockingEndpointSynchronization` supplies the shared routing tables, queues and locks.

[API documentation](https://docs.rs/sakuya_sync_std/0.1.0-alpha.2) · [sakuya repository](https://github.com/opengensokyonet/sakuya)

## License

Code and examples are available under [Apache-2.0](LICENSE-APACHE) or [MIT](LICENSE-MIT), at your option. Explanatory documentation is licensed under [CC BY 4.0](LICENSE-CC-BY).
