# unauthenticated-fuzz

Fuzz targets for what a sakuya server does with a client's datagrams before it
has authenticated anything. This package is not a member of the sakuya
workspace and has its own dependency graph; no package of the workspace
depends on it.

- `first_flight` reads a client's first flight before the connection exists:
  datagrams of several packets, protected with the client's real Initial keys,
  and the CRYPTO fragments in them, reordered, repeated, damaged, from other
  links, and with the reading cancelled and started again.
- `stateless_check` gives `StatelessCheck` first datagrams and late Initials,
  with the server's own address validation tokens returned from other
  addresses, in other versions, late, twice or altered.

The fuzzer's input chooses the steps, so the packets get past the header and
the packet protection. Each target keeps a model of what the server may
accept, and fails when the result differs from it.

## Running

Run these from this directory, with
[cargo-fuzz](https://github.com/rust-fuzz/cargo-fuzz). rustup selects the
toolchain of the repository root.

```sh
cargo fuzz run --fuzz-dir . -O -a first_flight -- -max_total_time=1800 -max_len=4096
cargo fuzz run --fuzz-dir . -O -a stateless_check -- -max_total_time=1800 -max_len=4096
```

`-a` keeps the debug assertions of the crates in an optimized build.
