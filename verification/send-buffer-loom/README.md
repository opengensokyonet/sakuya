# send-buffer-loom

Explores the send buffer budget of `sakuya_stream_v1`
(`SharedSendBufferBudget`) with [loom](https://github.com/tokio-rs/loom).
Writers that wait for the budget are woken one at a time, so a wake-up that goes
to nobody, or to one that never comes back, must not leave another waiting while
there is room.

This package compiles the budget and waker registry source files from
`sakuya_stream_v1` with loom's mutex and atomics. The models require
`--cfg sakuya_loom` and explore up to five preemptions per execution.

This package has its own Cargo workspace and dependency graph.

## Running

Run from this directory. Rustup selects the toolchain of the repository root.

```sh
RUSTFLAGS="--cfg sakuya_loom" cargo test --release
```

## What the models check

In each a writer waits, and loom reports a deadlock if it is never woken:

- Two writers wait, or come to wait, while room for one comes back; what each
  writes is released in turn.
- Two writers wait, or come to wait, while room for both comes back at once and
  other data stays kept, so that the first has the second woken.
- A writer that was woken never comes back, while two threads release data: the
  last there is, or other data stays kept.
- A writer gives up while it is woken, and other data stays kept.
- A writer that was woken never comes back, while one thread releases the last
  data and another lends storage, or gives lent storage back.

## What they do not check

The writers are written here, as a stream set makes them: which calls the stream
sets of `sakuya_connection` make, and in what order, is for its own tests.
