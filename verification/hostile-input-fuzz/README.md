# hostile-input-fuzz

Fuzz targets for `sakuya` covering two classes of adversarial network input:
**pre-authentication** first-flight / stateless-check paths (`first_flight`,
`stateless_check`) and **post-handshake** full-composition adversarial peer
interaction (`hostile_peer`). This package is outside the root `sakuya`
workspace and has its own dependency graph (no workspace crate depends on it).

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
- **How a packet is judged**: each packet of the peer carries what it may and
  must bring about. It is judged when it arrives, also when it was delayed,
  against the state of that moment: the limits that the endpoint sent (also in
  packets that were lost), the octets and final size of each stream, the
  connection IDs, the paths and the key generations. An error code is allowed
  only in the step of the packet that allows it, and a rule that must end the
  connection has to end it in that step. Where the endpoint can have dropped the
  packet (another address than that of the path, a retired connection ID, a late
  packet number that the endpoint takes for a repeat, RFC 9000 §13.2.3, the first
  packet of a key generation on a path that was idle, as sakuya specifies), what it
  must do becomes what it may do, for that packet only. For the octets and the
  final size of a stream the target keeps the least and the most that can have
  arrived.
- **Invariants verified (R1–R7)**:
  - **R1 (No panics)**: built with `-O -a` (`debug_assert!` + overflow checks).
  - **R2 (Bounded work)**: poll rounds per step `<= 64` and outgoing datagrams
    per step `<= 128` under strict real-`Waker` scheduling.
  - **R3 (Liveness & termination)**: at the end the peer answers the challenges,
    and the endpoint has to acknowledge a PING on a path in use, unless the
    connection closes, arbitrary frame bytes arrived or no path is left. The
    endpoint can have no connection ID for the address in use when it retired one,
    or when the peer gave a new one and more than one address could use it. The
    peer then acknowledges what the endpoint sent and gives a new ID with the PING.
    Once that is acknowledged, it sends another PING without one, if no other
    address can have taken the ID. A change of the address without a new ID is no
    such case. A close with `CONNECTION_ID_LIMIT_ERROR` meanwhile is a failure.
    Driver termination, every parked application future woken by a real `Waker` and
    resolving to `Poll::Ready`, plus post-end silence (no sends and no wakeups
    after `Poll::Ready`).
  - **R4 (Close reasons)**: the reason that the connection reports, from the
    start of the closing period, is one that the step allows and one that a
    broken rule demands (RFC 9000 / 9001 / 9221 / 10069 and draft-11 of
    RESET_STREAM_AT; stream, connection and stream-count limits, frames for
    streams that were not created, where RFC 9000 demands an error, or that go
    one way, `active_connection_id_limit`, path IDs above the limit). The `CONNECTION_CLOSE` frames that were sent carry the
    same code. `INTERNAL_ERROR` is never allowed.
  - **R5 (Wire invariants & payload integrity)**: every 1-RTT packet of the
    endpoint opens (until arbitrary frame bytes arrived); no packet number is
    used twice on a path, and they increase on each link (except for a sealed
    `CONNECTION_CLOSE` that is sent again, RFC 9000 §10.2.1); zero reserved bits,
    no unadvertised `DATAGRAM`/`RESET_STREAM_AT`, peer flow-control limits, no
    sends after `PATH_ABANDON`, and silence once the peer closed or no path is left. Stream bytes
    are compared as they are read, a stream ends where the peer ended it, and a
    DATAGRAM is delivered once at most. A DATAGRAM of the application goes out once
    at most and not after it was withdrawn, is refused only if the peer takes none
    of its size or 16 wait, and what its ticket reports is what was sent. An acknowledgment covers only packets
    that the peer sent and that open.
  - **R6 (Bounded memory & subsystem queues)**: a marked global allocator tracks
    the heap of the endpoint inside `memory::running`. The ceilings were measured
    (`STATS=1`) and grow with the stream handles, the paths, the connection
    window and the packets that were not acknowledged. `PATH_RESPONSE <= 8` per link per step
    (`KEPT_CHALLENGES`), and the bounds of both DATAGRAM queues.
  - **R7 (Zero leaks on drop)**: all local CID route registrations and marked
    heap bytes return strictly to `0` after teardown.
- **Seeds**: `seeds/hostile_peer/` has an input for each group of actions, for
  each rule above that must end the connection, and for failures of earlier
  versions of the target.
- **Not checked (`hostile_peer`)**:
  - once arbitrary frame bytes other than PADDING and PING arrived: that a broken
    rule ends the connection, the stream bytes and where a stream ends, that each
    packet of the endpoint opens, and that it still answers;
  - `RESET_STREAM` and `STREAM_DATA_BLOCKED` for a stream that the endpoint did not
    create, and errors on a stream whose data arrived in full, or that nobody
    reads and whose final size is known: RFC 9000 (§4.5) does not demand an error,
    so one is allowed;
  - that the endpoint sends a `CONNECTION_CLOSE` when it closes, and that the
    idle timeout comes when it is due;
  - data that arrived in full and is not delivered, the errors that a reader
    gets, and what a reader that stopped early missed;
  - that a DATAGRAM of the application goes out in the end: one that the endpoint
    lets go, for example with its ticket, shows only once more than 16 wait;
  - which address gets the only connection ID that is left (a test of
    `sakuya_connection` has that), and whether the endpoint had one left before the
    peer gave a new one at the end;
  - that the endpoint still answers when it can have no connection ID and more
    than 8 of its retirements may not be over, so that the peer must not give a
    new one; an acknowledgment that comes after 75 ms, or once the peer used
    another link, may not end them;
  - on a path other than the first that the peer used from more than one address,
    once it gave a new connection ID: that the endpoint acknowledges a PING that
    comes without one;
  - whether the endpoint had no address left when it closes with
    `NO_VIABLE_PATH`, or silently after a path validation: the target asks only
    whether the peer can have left some `PATH_CHALLENGE` without a right answer,
    and takes one that an action answered for such;
  - that the endpoint answers `PATH_ABANDON` with one of its own (RFC 10069 §3.4),
    that the connection ends once no path is left, and that no path is left when
    it ends for that: the target asks only whether a path was abandoned;
  - a breach in the first packet of the current key generation on a path that was
    idle at the update, which the target takes for a packet that can be dropped;
  - whether the endpoint keeps to the stream limits and the
    `active_connection_id_limit` of the peer, and what it sends on its streams
    (their bytes, and that a FIN and a final size agree);
  - TLS messages other than a KeyUpdate at the start of the CRYPTO data to a
    server;
  - long header packets after the handshake, and the packets that the endpoint
    sends while the target waits for the driver to end;
  - memory while the connection closes, and the bound of 8000 packets without an
    acknowledgment, which takes more steps than an input has.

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
cargo fuzz run --fuzz-dir . -O -a hostile_peer corpus/hostile_peer seeds/hostile_peer -- -max_total_time=1800 -max_len=4096
```

New inputs go to the first directory, so `corpus/hostile_peer` (ignored by git)
comes before the seeds; create it first. To run the seeds only, without fuzzing:

```sh
cargo fuzz run --fuzz-dir . -O -a hostile_peer seeds/hostile_peer -- -runs=0
```

`-a` keeps the debug assertions of the crates in an optimized build. For
`hostile_peer`, set `STATS=1` when replaying seeds to print per-input live heap
peaks and how the connection ended, `TRACE=1` to print each action, each
packet that arrives and each packet that is sent with its frames, or `LIVEMAP=1` to dump live allocation stacks on R6/R7
failures.
