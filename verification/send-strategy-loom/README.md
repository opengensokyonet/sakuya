# send-strategy-loom

Explores the ranked send strategy of `sakuya_connection` with
[loom](https://github.com/tokio-rs/loom). One thread plans and fills
datagrams as a sending call does, while another, an application's, changes
what is to be sent. More than two streams wait, so the datagrams are planned by
turns: the filling reads each stream's state only when it comes to it. While the
congestion window makes streams wait, planning first looks at all of them, in no
order.

The required `--cfg sakuya_loom` flag selects loom's locks and atomics for what
the strategy shares with the application's threads, except the two atomics that
count the holds of wakes (`ranked/held_wakes.rs`). Loom explores their
interleavings, up to four preemptions in each.

This package has its own Cargo workspace and dependency graph.

## Running

Run from this directory. Rustup selects the toolchain of the repository root.

```sh
RUSTFLAGS="--cfg sakuya_loom" cargo test --release
```

## What the models check

- A stream reset while datagrams are filled is written before the reset or not
  at all, and the other streams are all written.
- A stream opened while datagrams are filled is written, also when all the
  others were reset and a datagram was planned that nothing is written into.
- A stream that did not fit, and comes to fit while datagrams are filled, is
  written.
- While the congestion window makes streams wait, one opened with little to
  write opens a datagram, and a stream that waits, also one that comes to
  wait only while a datagram is planned, is written once the window opens.

In each, the sending call plans again only when it wrote something or was
woken, so a wake-up that is lost leaves data unwritten. The strategy also
compares each plan by turns with the plan of all intents (the feature
`test-util`), which holds while the other thread changes them too.

## What they do not check

No model puts off wakes with `hold_wakes`, and loom does not see the two atomics
behind it. They rely on the one order of all `SeqCst` operations, which loom 0.7
does not model: it takes `SeqCst` loads and stores for acquire and release ones,
and would report lost wake-ups that cannot happen.
