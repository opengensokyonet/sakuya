# sakuya

QUIC transport implementation for Open Gensokyo Network, administratively supported by Starspun Works.

The repository is at an early stage. It holds a QUIC version 1 implementation: a client and a server connect through endpoints over UDP, complete the handshake, and open streams to send and receive data, and they interoperate with quinn, quiche and quic-go. The APIs are experimental and are not stable production APIs.

## Layout

Each package has its own documentation in its `src/lib.rs`; `cargo doc --workspace --no-deps --open` builds it.

### Wire formats

- `crates/sakuya_var_int`: the variable-length integers of QUIC (RFC 9000 §16), read and written whole in memory over `Buf` and `BufMut`, and decoded and encoded with `nitori_codec` and `nitori_tlv` on sources and sinks for formats on byte streams. `VarInt::to_encoding()` and `VarIntField::to_encoding()` return an `EncodedVarInt`. Use `as_bytes()` to get just its wire bytes. A payload keeps its `VarInt` byte budget across `usize` skip steps. The package depends on `nitori_codec`, `nitori_tlv`, `nitori_io` and `nitori_call`, and builds without the standard library, for the HTTP packages of iku.
- `crates/sakuya_wire`: the wire-level value types that every QUIC version shares (RFC 8999: versions, raw connection IDs, version-independent headers) and the composition of parts (`parts`), read and written whole in memory over `Buf` and `BufMut`; it depends on `nitori_io`.
- `crates/sakuya_wire_v1`: the wire-level value types of QUIC version 1 (RFC 9000: connection IDs, stream IDs, packet numbers, version 1 headers and packets, frames, parameters and transport parameters); it depends on `sakuya_wire`, `sakuya_var_int` and `nitori_io`.
- `crates/sakuya_wire_v2`: the QUIC version 2 header definitions (RFC 9369: the version number, long-header packet type bits, a recognizer for version 1 and 2 long headers), sharing the frames, parameters and short headers of version 1; it depends on `sakuya_wire` and `sakuya_wire_v1`.
- `crates/sakuya_wire_version_negotiation`: the `version_information` transport parameter and the `VERSION_NEGOTIATION_ERROR` code of Compatible Version Negotiation (RFC 9368); it depends on `sakuya_wire`, `sakuya_wire_v1`, `sakuya_var_int` and `nitori_io`.

### Packet protection

- `crates/sakuya_packet_protection_v1`: the packet protection primitives of RFC 9001 (Initial secrets, key derivation, header protection, AEAD protection, the Retry integrity tag) built directly on the cryptographic traits of `nitori_crypto`; it depends on `sakuya_wire_v1`, `kasen_handshake` and `nitori_crypto`.
- `crates/sakuya_packet_protection_v2`: the packet protection primitives of QUIC version 2 (RFC 9369 §3.3: the version 2 marker and its labels and constants); it depends on `sakuya_packet_protection_v1`, `sakuya_wire`, `sakuya_wire_v1`, `sakuya_wire_v2`, `kasen_handshake` and `nitori_crypto`.
- `crates/sakuya_packet_protection_multipath`: the 1-RTT packet protection of Multipath QUIC (RFC 10069 §2.4), whose AEAD nonce combines the path ID and the packet number; it depends on `sakuya_packet_protection_v1`, `sakuya_wire_v1`, `sakuya_wire_multipath`, `kasen_handshake` and `nitori_crypto`.

### Recovery

- `crates/sakuya_recovery_v1`: loss recovery, congestion control (NewReno, CUBIC, BBRv3) and datagram size probing for a link path, as replaceable traits with implementations; it depends on `sakuya_wire_v1` and `sakuya_link` and reads no clock.

### Streams

- `crates/sakuya_stream_v1`: the contracts of a stream's send and receive directions (send and receive buffers, flow-control and termination policies, reset targets and facts) and their simple implementations; it depends on `sakuya_wire`, `sakuya_wire_v1` and `sakuya_var_int`.
- `crates/sakuya_receive_buffer_paged`: the default receive buffer of streams and of CRYPTO data: it keeps the accounted end, the final size and destruction around a reassembly buffer from nitori, by default the one that copies the received data into pages aligned to stream offsets; it depends on `nitori_buffer`, `sakuya_stream_v1` and `sakuya_var_int`.
- `crates/sakuya_stream_receive_buffer_fragmented`: a stream receive buffer that holds the received data as fragments in a `BTreeMap`; it depends on `sakuya_stream_v1`, `sakuya_wire_v1` and `sakuya_var_int`.
- `crates/sakuya_stream_sets`: the stream sender and the stream receiver, synchronous cores that take the resets of RFC 9000, and the stream resets a connection is composed with; it depends on `sakuya_stream_v1`, `sakuya_wire`, `sakuya_wire_v1` and `sakuya_var_int`, and with its feature `reset_stream_at` on `sakuya_stream_reset_stream_at` and `sakuya_wire_reset_stream_at`.

### Connections

- `crates/sakuya_connection` provides the QUIC connection tree, its transport driver and the operations an external handshake or migration policy uses. The host receives `Started { connection, handshake }`. Use `ConnectionDriver::exclusive(connection)?` for direct ownership. For shared access, wrap the connection in storage such as `Rc<RefCell<_>>`, claim it with `ConnectionDriver::new(state.clone())?`, then create a handle with `ConnectionHandle::new(state)?`. Poll the driver alongside the handshake. Dropping the driver ends the connection. An application close records the first reason and schedules the close request through a component waker borrowed in the same operation. Public loans accept `PublicNeed`. Extensions use `lend_authorized` with the proof for their own state. The host can also [choose the stream set and DATAGRAM queues as the handshake progresses](crates/sakuya_connection/src/v1/continuation.rs). Core dependencies include `nitori_driver`, `nitori_clock`, `kasen_handshake`, `sakuya_stream_sets`, `sakuya_receive_buffer_paged`, `sakuya_stream_receive_buffer_fragmented`, `sakuya_stream_v1`, `sakuya_recovery_v1`, `sakuya_packet_protection_v1`, `sakuya_datagram_routing_v1`, `sakuya_link`, `sakuya_wire`, `sakuya_wire_v1` and `sakuya_var_int`.
- `crates/sakuya_connection_handshake` runs client and server handshakes with kasen on a connection of `sakuya_connection`. A client that needs 0-RTT must opt in with `ClientHandshakeSettings::early_data` and have a ticket that permits it. The `connection_io` module gives kasen's handshake functions the connection, and its `first_flight` module can read a ClientHello while the server connection only receives packets.
- `crates/sakuya_connection_migration` runs a client's optional search for a server's preferred address after handshake confirmation. It obtains a link and submits it to `sakuya_connection` for validation. The connection decides when to switch.
- `crates/sakuya_connection_keep_alive` provides `keep_alive`, a future the host runs alongside the connection driver to request periodic PINGs on each active path. It requires no extra protocol part.
- `crates/sakuya_connection_defaults` supplies the host’s one-stop connection choices and extension defaults macros (`host_choices!`, `extension_choices!`). Its `datagram`, `reset_stream_at`, `multipath` and `grease_quic_bit` features supply default host choices for those extensions. The connection’s protocol list selects which extensions take part.
- `crates/sakuya_connection_version_negotiation`: Compatible Version Negotiation (RFC 9368) as a root part of a connection composition in place of the version 1 part. Its `version_information` slot follows the base transport parameters. It depends on `sakuya_connection`, `sakuya_wire_version_negotiation`, `sakuya_packet_protection_v1`, `sakuya_stream_sets`, `sakuya_stream_v1`, `sakuya_wire`, `sakuya_wire_v1`, `sakuya_var_int`, `kasen_handshake`, `nitori_bytes`, `nitori_call`, `nitori_driver`, `nitori_hetero` and `nitori_io`.
- `crates/sakuya_connection_v2`: the version suites for that part, QUIC version 2 only or compatible negotiation between versions 1 and 2 (RFC 9369, RFC 9368); it depends on `sakuya_connection_version_negotiation`, `sakuya_packet_protection_v2`, `sakuya_wire_version_negotiation`, `sakuya_wire` and `sakuya_wire_v1`.

### Endpoints

- `crates/sakuya_endpoint_v1` shares a routing domain across bindings. Give `Endpoint::new` a receiver for unmatched datagrams and run one driver per binding. Choose the role and configuration for each outgoing link or registered incoming attempt. After reading the ClientHello, the host can hand off the first flight and receive subsequent datagrams for forwarding with `into_passthrough_handoff`. It uses `sakuya_datagram_routing_v1` for routing, `nitori_sync` for shared state, `sakuya_connection_handshake` for optional ClientHello reading and `sakuya_connection` for transport.
- `crates/sakuya_datagram_routing_v1`: the routing of received UDP datagrams to registered deliverers, and the claim mechanism by which several candidates compete for one datagram; it depends on `sakuya_link`, `sakuya_wire`, `sakuya_wire_v1` and `sakuya_var_int`.

### Host adapters

- `crates/sakuya_link` defines links, binding identities and the operations for accepting and connecting links. Dropping the last binding handle stops acceptance and preserves live links. Call `LinkBinding::end` to end them too. A link reports its local datagram size limit separately from the size that probing has shown to work. It uses `nitori_id`, `nitori_hetero`, `nitori_bytes` and `bytes`.
- `crates/sakuya_udp_tokio`: the UDP link driver over a tokio runtime, on Linux, on macOS 15 or later, and on Windows 10 version 2004 or Windows Server 2022 or later: it gives a binding for one address, one interface or the whole host, follows the interfaces and addresses as they change, and sends each link's datagrams through its own interface, with ECN, on Linux with GSO and GRO, and on Windows with GSO. It depends on `sakuya_link` and `nitori_clock`, and makes its system calls through `nix` and `rustix`, on macOS through `sakuya_udp_macos` as well, and on Windows through `sakuya_udp_windows` and `socket2`. Bindings discard datagrams from unknown peers by default. Use `UdpBindingConfig::server()` to accept new peers. What is different on macOS and Windows is in the documentation of the crate.
- `crates/sakuya_udp_macos`: the two calls of macOS that UDP links take and that need unsafe code: one opens a socket for the kernel's network events, which tell when an interface is connected or disconnected, comes or goes, and when an address does, and one reads the MTU of every interface. It depends on `nix`, `rustix` and `snafu`; on other systems it is empty.
- `crates/sakuya_udp_windows`: the calls of Windows that UDP links take and that need unsafe code, for Windows 10 version 2004 or later and Windows Server 2022 or later: the socket options `socket2` lacks, a receive that tells a datagram's ECN codepoint and where it arrived, the adapters with their MTUs and addresses, and a subscription to their changes. It depends on `windows-sys`, `tokio` and `snafu`; on other systems it is empty.
- `crates/sakuya_sync_std`: the wrappers and tables for an endpoint's shared state that synchronize with the locks of std, for hosts whose handles, drivers and connections are on several threads; it depends on `sakuya_connection`, `sakuya_datagram_routing_v1`, `sakuya_endpoint_v1` and `nitori_sync`.

### Diagnostics and testing

- `crates/sakuya_qlog_v1`: `QlogWriter`, which writes the events of a connection as a qlog JSON-SEQ file; it depends on `sakuya_connection` and `nitori_clock`.
- `crates/sakuya_connection_id_strategy_checks` provides contract checks for destination connection ID strategies.
- `crates/sakuya_test_support`: what the tests and test programs of the workspace share (test certificates, a verifier for test roots, measuring counters, a network in memory with impairments); not for production use.
- `crates/sakuya_v1_test_compositions`: shared trait bounds for reusable generic QUIC version 1 test compositions; not for production use.
- `crates/sakuya_v1_test_compositions/client`: shared generic QUIC version 1 client driver composition for tests (`sakuya_v1_test_client`), enabled behind its `active` feature; not for production use.
- `crates/sakuya_v1_test_compositions/server`: shared generic QUIC version 1 server driver composition for tests (`sakuya_v1_test_server`), enabled behind its `active` feature; not for production use.
- `crates/sakuya_interop`: an hq-interop server and client for the QUIC interop runner, with test cases of their own for the DATAGRAM and reliable stream reset extensions; not for production use.

### Extensions

An extension has a package named `sakuya_<layer>_<extension>` in each protocol layer it changes. It depends on the package of its layer and on the extension’s lower layers. A connection package can also provide a `qlog` feature for diagnostics.

| | wire | stream | connection | qlog |
| --- | --- | --- | --- | --- |
| DATAGRAM (RFC 9221) | `sakuya_wire_datagram` | — | `sakuya_connection_datagram` | `sakuya_connection_datagram` with `qlog` |
| QUIC Bit (RFC 9287) | `sakuya_wire_grease_quic_bit` | — | `sakuya_connection_grease_quic_bit` | `sakuya_connection_grease_quic_bit` with `qlog` |
| RESET_STREAM_AT (reliable stream reset draft) | `sakuya_wire_reset_stream_at` | `sakuya_stream_reset_stream_at` | `sakuya_connection_reset_stream_at` | `sakuya_connection_reset_stream_at` with `qlog` |
| Multipath QUIC (RFC 10069) | `sakuya_wire_multipath` | — | `sakuya_connection_multipath` | `sakuya_connection_multipath` with `qlog` |
| Address discovery (observed address draft) | `sakuya_wire_address_discovery` | — | `sakuya_connection_address_discovery` | — |

Each frame set part declares the inclusive ranges of Frame Type values it claims. The [frame set](crates/sakuya_wire_v1/src/frame/set.rs) uses `sakuya_var_int::ClaimedVarInts` to check those ranges. `sakuya_connection::composition!` checks for overlaps during `cargo check`. For a standalone set, use `sakuya_wire_v1::assert_frame_types_disjoint!(Set)`. Evaluating the combined claims or building a frame reader also rejects overlaps at compile time.

The connection arguments omit these transport parameters by default, even when the protocol list includes their parts.

- For `max_datagram_frame_size`, use `DatagramConnectionArgs::recommended()` to advertise 65535. On the established layer, `LocalDatagrams::local_max_datagram_frame_size` distinguishes an omitted parameter from an explicit zero.
- For `reset_stream_at`, set `ResetStreamAtConnectionArgs::transport_parameters` to `list![Some(ResetStreamAt)]` using the parameter from `sakuya_wire_reset_stream_at`. Read the local advertisement with `LocalResetStreamAt::local_advertises_reset_stream_at`.
- For `grease_quic_bit`, enable reception of a clear QUIC Bit on the binding and use `GreaseQuicBitConnectionArgs::enabled()`.

Each connection defers stream events, retired path identities and waiter notifications until its own enclosing borrows end. Borrowing another connection on the same thread does not delay those effects. Extensions can use `ConnectionHandleState::deferred_wakes` or `ConnectionHandle::deferred_wakes` to register tasks on the connection’s queue.

Multipath QUIC uses `sakuya_packet_protection_multipath` for path-scoped 1-RTT protection. The connection package provides path ID limits and lifetimes, path-specific ACK and connection ID frames, and qlog output. A host can claim an additional path through the connection handle and add a link for validation. Path operations select the required capabilities by type. When opening or claiming a path leaves a hint pending, or a status change queues a frame, the operation borrows the path component’s waker with `WakerOf` and schedules it at normal priority.

The package of an extension in the `stream` layer defines the extension's reset targets, reset facts and frames. `sakuya_stream_sets` adds the extension to its stream sender and stream receiver behind the feature named after the extension.

### Verification

None of these is a member of the workspace, and no package of the workspace depends on them; each has a README.

- `verification/wire-differential`: differential, robustness and fuzz tests of `sakuya_wire`, `sakuya_wire_v1` and `sakuya_packet_protection_v1` against quinn-proto, s2n-quic-core and rustls.
- `verification/hostile-input-fuzz`: fuzz targets for a hostile peer after the handshake (`hostile_peer`), for reading a client's unauthenticated first flight (`first_flight`) and for `StatelessCheck` (`stateless_check`, address tokens, Retry and `INVALID_TOKEN` closes; Version Negotiation and Stateless Reset are not covered here yet).
- `verification/routing-shuttle`: Shuttle models of `sakuya_datagram_routing_v1` composed with the tables of `sakuya_sync_std`.
- `verification/claim-loom`: loom models of the claim core of `sakuya_datagram_routing_v1`.
- `verification/send-strategy-loom`: loom models of the ranked send strategy of `sakuya_connection`.
- `verification/send-buffer-loom`: loom models of the send buffer budget of `sakuya_stream_v1`.
- `verification/interop`: runs of the `sakuya_interop` programs against themselves and quic-go in docker containers, by a weekly and on-demand workflow.
- `verification/interop-runner`: runs of the QUIC Interop Runner between sakuya and sixteen other implementations, by a daily and on-demand workflow, with the results published at <https://opengensokyo.net/interop/>.
- `verification/instruction-count`: comparisons of the instructions that a datagram takes in two revisions, over the network in memory, by a daily and on-demand workflow.

Byte IO, the call mechanism, process-unique identities, cryptographic capabilities and the families that synchronize shared state come from [nitori](https://github.com/opengensokyonet/nitori), and the TLS 1.3 handshake from [kasen](https://github.com/opengensokyonet/kasen).

## Development

Install [rustup](https://rustup.rs/). The repository pins `nightly-2026-12-22` with rustfmt, Clippy and the `x86_64-unknown-none` target in `rust-toolchain.toml`; run commands from the repository root so rustup selects this toolchain. Nightly language features are required. Packages remain unpublished (`publish = false`).

The `nitori_*` packages used by the workspace (`nitori_bytes`, `nitori_buffer`, `nitori_call`, `nitori_clock`, `nitori_clock_tokio`, `nitori_codec`, `nitori_crypto`, `nitori_crypto_aws_lc`, `nitori_crypto_ring`, `nitori_driver`, `nitori_driver_timer`, `nitori_hetero`, `nitori_id`, `nitori_io`, `nitori_sync` and `nitori_tlv`) are Git dependencies on [nitori](https://github.com/opengensokyonet/nitori), `kasen_handshake` is a Git dependency on [kasen](https://github.com/opengensokyonet/kasen), and `snafu` is a Git dependency, each pinned to a specific commit in `Cargo.toml`; Cargo fetches them automatically. The workspace takes `nitori_call`, `nitori_codec`, `nitori_hetero`, `nitori_io`, `nitori_sync` and `kasen_handshake` without their default `std` feature, and the packages and tests that use what needs the standard library turn it on. `sakuya_interop`, `sakuya_test_support` and the tests of `sakuya_connection`, `sakuya_connection_address_discovery`, `sakuya_connection_datagram`, `sakuya_connection_keep_alive`, `sakuya_connection_reset_stream_at` and `sakuya_endpoint_v1` also use `nitori_crypto_aws_lc`, which builds aws-lc-rs from C sources and needs a C compiler and CMake.

From the repository root:

```sh
scripts/check.sh
```

It checks formatting, the sources of the Git dependencies, the package list of the README Layout, Clippy, the tests, doctests and documentation with warnings denied. For each package that declares `no_std`, it runs the build and Clippy for `x86_64-unknown-none` without default features. It also runs the doctests of `sakuya_connection_defaults` separately without default features to check disabled extension groups. A failed item does not stop the others; the script lists them at the end. The script works in groups; `scripts/check.sh tests`, for example, runs one of them. Environment variables that Cargo reads, such as `CARGO_NET_OFFLINE`, `CARGO_BUILD_JOBS`, `RUST_TEST_THREADS` and `CARGO_TARGET_DIR`, apply to it.

There are two groups for Clippy. Both check the whole workspace with all features, and they differ in what else they check:

- `lint`, which runs by default, checks the whole workspace with default features and then the library and programs of each package alone. Packages that do not use `sakuya_connection`, even in their tests, also have their tests, examples and benches checked alone. In the other packages it misses a Cargo feature that a test, example or bench needs and its package does not ask for, if another package in the workspace asks for it.
- `lint-per-package` checks the library and programs of each package alone and then all its targets, so it finds such a feature. It takes longer.

CI checks what `lint-per-package`, `tests` and `tests-all-features` check, in more and smaller groups that run in separate jobs. `tests-2-of-3`, for example, tests the packages of the second of three parts. `scripts/check_part.py` divides the packages among the parts; a new package gets into one by itself. The parts of `tests-all-features` leave out the packages whose tests all features do not change, because the parts of `tests` run the same executables. `scripts/check.sh` lists all groups that CI runs. To check before a push all that these jobs check, run `scripts/check.sh lint-per-package tests tests-all-features`.

The tests of `sakuya_udp_tokio` that change interfaces and addresses are not among these: `cargo test` ignores them, and `scripts/test_network_namespace.sh` runs them in a user and network namespace of their own. It needs `unshare`, `setpriv`, `ip` and a system that lets unprivileged users make such namespaces; without them it says so and exits with 77. On macOS, `scripts/test_macos_interfaces.sh` does the same with virtual interfaces that the tests make and remove. It needs `python3` and a `sudo` that asks for no password, and exits with 77 without them. On Windows, `scripts/test_windows_interfaces.ps1` does it with internal virtual switches of Hyper-V, as an administrator and with the PowerShell module of Hyper-V, and exits with 77 without them.

For a one-off run of `scripts/check.sh lint-per-package` with Bash 5 or newer, set `CARGO_INCREMENTAL=0`, set `CARGO_BUILD_JOBS` to at least 5 and point `CARGO_TARGET_DIR` at a new or empty directory reserved for this run. The script checks `sakuya_interop` first. If it can make an isolated copy of the build artifacts with `cp --reflink=always`, it runs the remaining package checks alongside the all-features workspace check. The workspace gets half the jobs rounded down and the package checks get the rest. With 5 jobs, for example, the workspace gets 2 and the package checks get 3. The temporary copy needs space next to the target directory. With an existing build cache or when the conditions above are not met, the two groups run in sequence.

For development against local checkouts of nitori, kasen or SNAFU, an ignored `.cargo/config.toml` may patch their Git sources to local paths under `[patch."https://github.com/opengensokyonet/nitori"]`, `[patch."https://github.com/opengensokyonet/kasen"]` and `[patch."https://github.com/opengensokyonet/snafu"]`. Keep that configuration and the resulting lockfile changes out of commits; the committed lockfile records the public sources.

### Local incremental builds

For repeated edits on x86_64 Linux with glibc, try this command from the repository root with the pinned toolchain on your `PATH`.

```sh
CARGO_INCREMENTAL=1 scripts/cargo-incremental.sh check -p sakuya_var_int
```

The Bash script can tune jemalloc and glibc for one Cargo command and its child processes, including build scripts. Use `check`, `clippy` or `build` as the first argument. Results vary by machine and workload. Use plain Cargo again to opt out.

Tuning requires explicit `CARGO_INCREMENTAL=1`. The script uses Python 3 and nightly Cargo to read the merged Cargo configuration. It skips tuning if the environment or Cargo configuration sets `CI`, `MALLOC_CONF`, `GLIBC_TUNABLES` or a custom compiler or wrapper. It also runs Cargo unchanged with `--config` or if the configuration check or any of the `ld.so`, `rustc` and Clippy probes fail.

### Connection ID and path tests

To check your own destination connection ID strategy, add `sakuya_connection_id_strategy_checks` as a dev-dependency from the same checkout or Git source and revision as `sakuya_connection`. If migrating, remove the `connection_id_strategy_checks` feature from `sakuya_connection` and replace `use sakuya_connection::connection_id::strategy_checks;` with `use sakuya_connection_id_strategy_checks as strategy_checks;`.

The [contract tests](crates/sakuya_connection_id_strategy_checks/tests/contract.rs) show how to run the checks against the built-in strategy. They also use `sakuya_wire_v1` for connection IDs, reset tokens and limits. Run them with `cargo test -p sakuya_connection_id_strategy_checks --test contract`. Selecting only `sakuya_connection` skips these tests.

From the repository root on Linux, run the following checks with UDP loopback available.

```sh
cargo test -p sakuya_endpoint_v1 --lib --all-features
cargo test -p sakuya_endpoint_v1 --test loopback --all-features address_failure
cargo test -p sakuya_connection_multipath --lib --all-features
```

The loopback tests give a server only enough IDs for the handshake. A required preferred address makes server startup fail and releases the registration. A best-effort address can be omitted and both peers complete the handshake. The multipath tests cover path limits, retention, per-path frame feedback and packet protection across v1, v2 and compatible negotiation.

## License

Software and code examples are licensed under either [Apache-2.0](LICENSE-APACHE) or [MIT](LICENSE-MIT), at your option. Explanatory documentation is licensed under [CC BY 4.0](LICENSE-CC-BY). Contributors retain copyright in their contributions. Project names and logos are not licensed as trademarks by these licenses.
