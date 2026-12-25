# instruction-count

Compares the user-space instructions that sending and receiving a datagram take
in two revisions of this repository. The `Instruction count` workflow runs it
on demand, and daily to compare `main` with its commit of a week before; it
does not gate pushes. This package is not a member of the sakuya workspace and
has its own dependency graph; no package of the workspace depends on it.

## What is counted

The program in `src/main.rs` runs a client and a server endpoint in one
process, on one thread, over the network in memory of `sakuya_test_support`,
with tokio's paused clock and the default configuration of a connection. The
client downloads an answer on one stream; the network delays every datagram by
5 ms and loses and reorders nothing.

`compare.py` builds the program with the packages of each revision and runs it
under callgrind for an answer of 1 MiB and for one of 17 MiB. What the long
answer takes beyond the short one, divided by the datagrams that the server
sent beyond, is the result, so that the start and the handshake do not count.
callgrind tells the ends apart by the two functions that poll their futures.
Both results are for each datagram of the server: the server's includes
receiving acknowledgements, and the client's sending them. The table also has
the datagrams that each end sent: when the server fills its datagrams less,
each takes fewer instructions while the download takes more.

The program is built with `codegen-units = 1`, not with Cargo's default of 16.
With 16 units, a change anywhere in a package can move the borders between
them, and with them which calls are inlined. Between 24b26526 and 69388f9f that
alone added 3.4% for the server, though none of the commits changed what a
datagram takes; with one unit, both ends came out the same.

Absolute numbers change with the compiler and with what the CPU supports, so
none are recorded here. Compare only numbers of one run of `compare.py`.

## Prerequisites

- valgrind, with `callgrind_annotate`
- Python 3.9 or later, git and tar
- a Rust toolchain (the repository's `rust-toolchain.toml` selects it), a C
  compiler and CMake, as for the rest of the repository
- the commits to compare in the local clone

## Running

From the repository root, with the changes to measure committed:

```sh
verification/instruction-count/compare.py
```

It compares `HEAD` with the commit where it left `origin/main`, builds both
under `target/instruction-count`, prints a table and exits with 1 when an end
takes more than 2% above the base (`--threshold` changes that). `--base` and
`--head` name other commits, and `--runs` measures each program several times
and takes the median.

An increase that is intended does not fail the comparison when a commit after
the base says why, on a line of its message:

```text
Instruction-count: every packet now carries a second authentication tag
```

The line accepts every increase between the two revisions, not only that of its
commit; in the daily run, that is every increase of the week. A daily run that
passes again after failing has not necessarily seen a fix: a week after the
increase, the base has it too. The program and the network in memory are built
from each revision, so changing them changes the numbers as well.

## Not covered

- UDP sockets, and with them batching in the kernel (GSO and GRO).
- Loss, reordering, and links that limit the rate. A send here carries about 16
  datagrams, and an acknowledgement covers many more than two, so what a small
  batch costs shows less than on such links.
- What a change costs through inlining in a build with more than one codegen
  unit, as in Cargo's default release profile. Such a build also takes more
  instructions altogether than the one counted here.
- An increase that stays below the threshold in every week.
- Time: caches, branches and the kernel do not show in the count.
- The sockets' own cost is not left out but replaced: the network in memory
  copies and records each datagram, which counts for the end that sends it and
  is about a seventh of the server's instructions.
