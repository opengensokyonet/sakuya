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
  IDs, cross-version and Fixed-Bit-0 Initial and 0-RTT packets, both
  `RecordingEvents` and `NoEvents`, `FirstFlightLayout`, retained-byte limits,
  and cancellation/restart. Clean trajectories (selected by an entry bit) keep
  all strict model assertions active across the entire run, comparing CRYPTO
  bytes, errors, held 0-RTT packets, retained-byte bounds (including layout
  accounting under `NoEvents` and 1-datagram grace in `poll_fn`), every field
  of `FirstFlightLayout`, and (on QUIC v1 handoff runs via `FirstFlight::Read`
  into `ServerDriver`) `handshake_connection_id`, `ReceiveJournals` ACK ranges,
  `AckObligation` immediate Initial ACKs, recorded Initial packet events, and
  anti-amplification credit. Dirty trajectories inject random byte damage,
  truncation, trailing junk, and arbitrary frame bytes.
- `stateless_check` gives `StatelessCheck` first datagrams and late Initials,
  with the server's own address validation tokens returned from other
  addresses (covering both `NewTokenAddress::Validated` and
  `NewTokenAddress::LooselyMatched`), in other versions (v1/v2), late, twice,
  altered, or evicted under small `UsedNewTokens` capacities (1..=4). It
  verifies Retry packets (Fixed Bit, version, non-empty token, and integrity
  tag), decrypts and checks `CONNECTION_CLOSE(INVALID_TOKEN)` close packets
  under the client's original Destination Connection ID, and checks every
  input passed to `StatelessRetryPolicy`.

## Scope notes and not covered

- Both targets reuse sakuya's own wire header codecs and packet protection
  (`sakuya_wire_v1`, `sakuya_packet_protection_v1`, `sakuya_packet_protection_v2`)
  to protect client Initial packets, cut coalesced headers in `attempt()`,
  verify Retry integrity tags, and open `INVALID_TOKEN` close packets; the
  models verify state-machine and RFC decision rules rather than
  reimplementing cryptographic primitives or wire parsers.
- **Not covered**:
  - Version Negotiation (`version_negotiation`) and Stateless Reset.
  - Full `ConnectionDriver` handoff for QUIC v2 (`first_flight` checks
    `FirstFlight::Read` handoff through `ServerDriver` on QUIC v1, and checks
    `into_parts()` across both v1 and v2).
  - `stateless_check` hardcodes `AeadAddressTokens`'s Retry marker byte
    (`0x01`), uses a fixed single-CID `ConnectionIdGenerator` (which exercises
    both normal Retry and the `dcid == scid` fallback to `Admit`), matches
    `AeadAddressTokens`'s `now < expires_at` expiry rule (clock rollback before
    `issued_at` is accepted), and assigns each `NEW_TOKEN` a distinct expiry
    millisecond so earliest-expiry eviction is deterministic without inspecting
    private `NewTokenId` bytes (so equal-expiry `NewTokenId` tie-breaking is
    not covered).
  - On `first_flight` dirty trajectories (after random byte damage or arbitrary
    frame bytes), strict exact-match assertions relax to safety invariants
    (no panics, held-packet limits, and consistency checks); strict checks
    remain active throughout all clean trajectories.
- **Invalid Retry token verification (`stateless_check`)**: for the specific
  Initial packet selected by `attempt()` carrying an invalid Retry token,
  `stateless_check` strictly requires `SendInvalidTokenClose` (verified in
  full) when that packet opens under its derived client Initial keys, and
  strictly requires `Release(ReleaseReason::Unreadable)` when it fails to open
  (RFC 9000 §8.1.2). A token that is not valid and not marked as a Retry token
  requires the same `Release` when the packet fails to open, and counts as no
  token when it opens. An Initial too short to sample for header protection
  (RFC 9001 §5.4.2) is not selected.
- **Maintenance**: because this package is outside the root workspace and
  `.gitignore` ignores `Cargo.lock`, its `Cargo.toml` pins `kasen` and `nitori`
  revisions independently and must be kept in sync when the root workspace
  updates those revisions.

## Running

Run these from this directory, with
[cargo-fuzz](https://github.com/rust-fuzz/cargo-fuzz). rustup selects the
toolchain of the repository root.

```sh
cargo fuzz run --fuzz-dir . -O -a first_flight -- -max_total_time=1800 -max_len=4096
cargo fuzz run --fuzz-dir . -O -a stateless_check -- -max_total_time=1800 -max_len=4096
```

`-a` keeps the debug assertions of the crates in an optimized build.
