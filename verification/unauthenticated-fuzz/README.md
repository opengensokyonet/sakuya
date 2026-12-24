# unauthenticated-fuzz

Fuzz targets for two paths a sakuya server runs on a client's datagrams before
it has authenticated anything: reading the client's first flight and running
`StatelessCheck`. This package is not a member of the sakuya workspace and has
its own dependency graph; no package of the workspace depends on it.

- `first_flight` reads a client's first flight (`FirstFlightReadState`,
  `read_initial_with_for` and `read_first_flight_for`) before the connection
  exists: coalesced datagrams protected with the client's real Initial keys,
  CRYPTO fragments reordered, repeated, damaged, from other links, with
  short (< 1200 B) Initial datagrams, mismatched coalesced Source Connection
  IDs, 0-RTT packets, `FirstFlightLayout`, retained-byte limits, and
  cancellation/restart. The model applies the RFC 9000 / RFC 9369 acceptance
  rules directly and compares CRYPTO bytes, errors, held 0-RTT packets,
  retained-byte enforcement and every field of `FirstFlightLayout`.
- `stateless_check` gives `StatelessCheck` first datagrams and late Initials,
  with the server's own address validation tokens returned from other
  addresses, in other versions (v1/v2), late, twice, altered, or evicted under
  small `UsedNewTokens` capacities (1..=4). It verifies Retry packets,
  decrypts and checks `CONNECTION_CLOSE(INVALID_TOKEN)` close packets under
  the client's original Destination Connection ID, and checks every input
  passed to `StatelessRetryPolicy`.

## Scope notes

- Both targets reuse sakuya's own wire header codecs and packet protection
  (`sakuya_wire_v1`, `sakuya_packet_protection_v1`, `sakuya_packet_protection_v2`)
  to protect client Initial packets, cut coalesced headers in `attempt()`,
  verify Retry integrity tags, and open `INVALID_TOKEN` close packets; the
  models independently verify state-machine and RFC decision rules rather than
  reimplementing cryptographic primitives.
- Version Negotiation (`version_negotiation`) and Stateless Reset are not
  covered by this package yet.
- For an Initial packet with an invalid Retry token whose packet protection is
  unencrypted or damaged, `stateless_check` currently accepts either
  `SendInvalidTokenClose` (verified in full) or `Release`, pending the change
  that verifies Initial decryption before replying with `INVALID_TOKEN`.

## Running

Run these from this directory, with
[cargo-fuzz](https://github.com/rust-fuzz/cargo-fuzz). rustup selects the
toolchain of the repository root.

```sh
cargo fuzz run --fuzz-dir . -O -a first_flight -- -max_total_time=1800 -max_len=4096
cargo fuzz run --fuzz-dir . -O -a stateless_check -- -max_total_time=1800 -max_len=4096
```

`-a` keeps the debug assertions of the crates in an optimized build.
