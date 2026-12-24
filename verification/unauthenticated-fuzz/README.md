# unauthenticated-fuzz

Fuzz targets for `sakuya` covering two classes of adversarial network input:
**pre-authentication** first-flight / stateless-check paths (`first_flight`,
`stateless_check`) and **post-handshake** full-composition adversarial peer
interaction (`hostile_peer`). The package directory name `unauthenticated-fuzz`
is intentionally kept unchanged for now; this package is outside the root
`sakuya` workspace and has its own dependency graph (no workspace crate depends
on it).

## Pre-authentication targets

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

## Post-handshake target

- `hostile_peer` drives a full 4-part `ConnectionDriver` composition
  (`[v1::Part, multipath::Part, datagram::Part, reset_stream_at::Part]`) in
  either `Role::Server` or `Role::Client` over deterministic in-memory links,
  a manual clock, and deterministic crypto (`FixedCrypto` + `FixedX25519`).
  After completing a real TLS 1.3 handshake (`kasen_handshake`) to
  `HandshakeConfirmation::Confirmed` and capturing 1-RTT secrets via `KeyLog`,
  the helper peer is dropped and an adversarial peer takes over with hostile
  stream/reset/flow-control/CID/migration/ACK/key-update/multipath/DATAGRAM/raw
  actions, network impairments (drop, delay/reorder, duplicate, ciphertext
  corruption), local application tasks, and repeat amplification (up to 1024
  steps).
- **Configuration axes** (4-byte input header): role (server/client), multipath
  negotiation, `max_datagram_frame_size`, `reset_stream_at`,
  `DisableActiveMigration`, zero-length local CID (single-path), low
  `KeyUpdateThreshold`, near-limit AEAD failure injection
  (`AeadUsage::having_failed((1 << 52) - 2)` via `sakuya_connection/test-util`),
  and small initial flow-control / stream / CID / idle limits.
- **Invariants verified (R1–R7)**:
  - **R1 (No panics)**: built with `-O -a` (`debug_assert!` + overflow checks).
  - **R2 (Bounded work)**: poll rounds per step `<= 64` and outgoing datagrams
    per step `<= 128` under strict real-`Waker` scheduling.
  - **R3 (Liveness & termination)**: end-of-run 1-RTT liveness probe, driver
    termination, every parked application future woken by a real `Waker` and
    resolving to `Poll::Ready`, plus post-end silence (no sends and no wakeups
    after `Poll::Ready`).
  - **R4 (RFC close error codes)**: mandatory-close violations checked against
    expected RFC 9000 / 9001 / 9002 / 9221 / 10069 / RESET_STREAM_AT draft-11
    transport error codes, wire `CONNECTION_CLOSE` code consistency, and
    unconditional ban on `INTERNAL_ERROR`.
  - **R5 (Wire invariants & payload integrity)**: strictly increasing 1-RTT
    packet numbers per path (with RFC 9000 §10.2.1 verbatim `SealedClosePacket`
    resends per closing link path), zero reserved bits, no unadvertised
    `DATAGRAM`/`RESET_STREAM_AT`, peer flow-control limits, no sends after
    `PATH_ABANDON`, Draining/IdleTimeout/Ended silence, and end-to-end stream
    byte & DATAGRAM payload verification on non-raw runs.
  - **R6 (Bounded memory & subsystem queues)**: marked global allocator tracks
    SUT heap inside `memory::running`, enforcing single-allocation and per-step
    live-heap ceilings (calibrated via `STATS=1`), `PATH_RESPONSE <= 8` per
    link per step (`KEPT_CHALLENGES`), and DATAGRAM receive queue bounds.
  - **R7 (Zero leaks on drop)**: all local CID route registrations and marked
    SUT heap bytes return strictly to `0` after teardown.
- **Seeds**: deterministic regression seeds covering all action groups and
  R1–R7 live in `seeds/hostile_peer/`.

## Scope notes and not covered

- `first_flight` and `stateless_check` reuse sakuya's own wire header codecs
  and packet protection (`sakuya_wire_v1`, `sakuya_packet_protection_v1`,
  `sakuya_packet_protection_v2`) to protect client Initial packets, cut
  coalesced headers in `attempt()`, verify Retry integrity tags, and open
  `INVALID_TOKEN` close packets; the models verify state-machine and RFC
  decision rules rather than reimplementing cryptographic primitives or wire
  parsers.
- **Not covered**:
  - Version Negotiation (`version_negotiation`) and Stateless Reset
    (`first_flight` / `stateless_check`).
  - Multi-threaded lock contention (covered by `claim-loom`, `routing-shuttle`,
    and locked stream-set tests) and QUIC v2 post-handshake (`hostile_peer`
    targets QUIC v1).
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
- **Baseline switch (`hostile_peer`)**: `model::ALLOW_BASELINE_M1_IDLE_PATH_KEY_UPDATE_DROP`
  explicitly scopes a single relaxation to known baseline issue `[M1]`
  (RFC 10069 §2.5 idle-path next-generation key-update drop while the previous
  generation has not expired). Flip this constant to `false` once the `[M1]`
  fix lands.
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
cargo fuzz run --fuzz-dir . -O -a hostile_peer seeds/hostile_peer -- -max_total_time=1800 -max_len=4096
```

`-a` keeps the debug assertions of the crates in an optimized build. For
`hostile_peer`, set `STATS=1` when replaying seeds to print per-input live heap
peaks, or `LIVEMAP=1` to dump live allocation stacks on R6/R7 failures.
