# interop-runner

Runs of the [QUIC Interop Runner](https://github.com/quic-interop/quic-interop-runner)
between sakuya and other QUIC implementations, through the runner's network
simulator, with sakuya's endpoint image built from this repository. The
`Interop runner` workflow runs them daily and on demand; they do not gate
pushes, and a failed test case does not fail the workflow. GitHub turns off
a public repository's scheduled workflows after 60 days without activity in
it; the daily runs then stop until the workflow is turned on again. Nothing
in this directory is a member of the sakuya workspace.

sakuya is not in the runner's public matrix: its image is built inside the
workflow, kept as an artifact of the run for a day and pushed to no registry,
and sakuya is added to the runner's `implementations_quic.json` only in the
workflow's checkout of the runner.

## Results

- **The workflow run's summary**: a matrix for sakuya as the server and as
  the client, a row for each peer and a column for each test case: ✓
  passed, ✗ failed, with the test case's log directory
  (`<server>_<client>/<test case>`), – unsupported (the program ended with
  exit code 127), ? no result. The peers' image digests are listed with it.
- **The artifacts of the run**: `runner-logs-<peer>`, the runner's logs of
  every test case it ran, with the simulator's packet captures and the TLS
  key logs; `runner-results-<peer>`, the runner's results as JSON. They
  are kept for 14 days.
- **The web pages at <https://opengensokyo.net/interop/>**: the runner's
  own web pages, showing the latest run and the results of up to 25 earlier
  runs of the workflow, with the logs of the latest run (files larger than
  2 MiB left out). Only runs on `main` publish them: the `deploy` job reads
  the earlier runs from the site as it is, keeping those whose result names
  a workflow run, and deploys the whole site with wrangler 4.157.0 as the
  static assets of the Cloudflare Worker `ogn-interop`, which
  `wrangler.jsonc` describes and which serves `opengensokyo.net/interop`
  and `opengensokyo.net/interop/*`. It needs the repository secrets
  `CLOUDFLARE_API_TOKEN`, a token that may edit the account's Workers and
  the zone's Workers routes, and `CLOUDFLARE_ACCOUNT_ID`.

## Peers and test cases

The workflow's default peers are the implementations of the runner's
`implementations_quic.json` that ran `handshake` and `transfer` against
sakuya in both roles on a developer machine (2026-11-18): quic-go, quinn,
quiche, ngtcp2, picoquic, lsquic, mvfst, neqo, msquic, s2n-quic, aioquic,
kwik, xquic, go-x-net, rama, and haproxy, which is only a server. nginx,
also only a server, joined them on 2026-12-24. sakuya also runs against
itself. Their images are the tags the file names, which are not pinned; the
summary lists the digests each run used.

nginx's image, from 2025-11, closes the connection with INTERNAL_ERROR on an
ACK frame with ECN counts (type 0x03; nginx logs "quic missing frame
handler"). sakuya writes no counts until a packet arrives marked, and nginx
marks none.

chrome (only a client) is left out of the defaults: it speaks HTTP/3 only and
ends `handshake` and `transfer` as unsupported.

In that check, with mvfst as the server and sakuya as the client,
`transfer` failed in all four runs, with mvfst resetting the stream of the
largest file (error code 0x3fffffffffffffff) after about 1.9 MB. mvfst's
HTTP/0.9 server gives up on a write that the stream's credit holds back
for 5 s; sakuya_interop now gives each bidirectional stream credit for a
whole file at once, and the test case passes (2026-11-19).

The test cases are those `run.sh` names: `handshake`, `transfer`,
`longrtt`, `chacha20`, `multiplexing`, `retry`, `resumption`, `zerortt`,
`keyupdate`, `amplificationlimit`, `blackhole`, `handshakeloss`, `transferloss`,
`handshakecorruption`, `transfercorruption`, `ecn`, `ipv6`, `v2`, `rebind-port`,
`rebind-addr` and `connectionmigration`. A manual run can choose other
peers and test cases. Against nginx `run.sh` leaves out
`handshakeloss`, `handshakecorruption`, `rebind-port` and `rebind-addr`
unless `TESTS` names them, and their cells in the matrix are empty. They fail
for what nginx does (runs on a developer machine, 2026-12-24):

- `handshakeloss` failed in two of seven runs and `handshakecorruption` in
  three of four, for one handshake each time. The network took the ServerHello
  each of the three or four times nginx sent it; by then nginx's congestion
  window was down to two packets and it had more than that in flight, so it
  sent only PING frames on its probe timeouts and never the ServerHello again.
  quic-go, ngtcp2 and quinn passed `handshakecorruption` in nine runs.
- `rebind-port` and `rebind-addr` fail with quic-go, ngtcp2 and quinn as the
  client too. In `rebind-port` with sakuya, nginx has no connection ID of the
  client left for the second new path: it takes two and does not retire the
  one of the path before.

With the other peers, some test cases fail for what the peer does, as the
packet captures of the workflow's runs of 2026-12-20 and 2026-12-21 show:

- `connectionmigration` with sakuya as the server fails against clients that
  do not move to the server's preferred address: go-x-net, kwik, msquic,
  mvfst, quic-go, quiche, quinn, s2n-quic and xquic. The runner then sees a
  single path. With s2n-quic as the server it fails because s2n-quic sends
  no preferred address.
- `rebind-port` and `rebind-addr` with go-x-net and haproxy as the server
  fail: both drop the packets that come from the client's new address, which
  RFC 9000 §9 allows as they send `disable_active_migration`.
- `amplificationlimit` with mvfst as the server fails: it sends over nine
  times what it received before it has validated the client's address.
- `zerortt`, `handshakeloss` and `handshakecorruption` with mvfst as the
  client fail: its script sends no packet for the first, and asks for all the
  files over one connection for the other two, where the runner counts 50
  handshakes.

Others fail for how the runner checks them:

- `zerortt` with haproxy as the server, and with aioquic as the client: the
  requests are in 0-RTT packets, but the runner counts all the client's 1-RTT
  bytes, with the probes of path MTU discovery among them. With quinn or rama
  as the server it fails now and then for the same reason.
- `connectionmigration` with ngtcp2 as the server, and often `rebind-addr`
  with mvfst as the server: the runner wants a PATH_CHALLENGE in the first
  packet on a new path, and theirs comes in a later one.

## QUIC versions and measurements

The [pinned runner](https://github.com/quic-interop/quic-interop-runner/blob/1458e18e271c55dae8acc972ee54714296b60c8f/testcases_quic.py)
checks both the long headers and the `version_information` transport
parameters for `v2`. The client starts in v1 and offers v2, the server
selects v2 (`0x6b3343cf`), and both send their Handshake packets in v2.
Keep `SSLKEYLOGFILE` enabled for the runner to check the handshake.
All other cases use QUIC v1. The endpoints speak `hq-interop`, so the
runner's `http3` case is unsupported. The runner does not register
`versionnegotiation` (an unsupported-version probe) as a test case.

The runner sets `TESTCASE=handshake` for `longrtt` and `multiconnect` for
`handshakeloss` and `handshakecorruption`. It uses `transfer` for
`multiplexing`, `amplificationlimit`, `blackhole`, `transferloss`,
`transfercorruption`, `ipv6` and both rebinding cases. Only the client
gets `keyupdate` and only the server gets `connectionmigration`. The other
endpoint gets `transfer` in each case.

The optional measurements `goodput` and `crosstraffic` each run five
transfers over a 10 Mbps link. Both endpoints get `TESTCASE=transfer`.
The first uses a 10 MiB file and the second a 25 MiB file with competing
TCP traffic from two iperf containers. Select them with `TESTS` to include
their rates in the summary and web pages. The daily matrix omits these
extra transfers and their packet captures.

## Files

- `Dockerfile`: sakuya's endpoint image, in two stages: the toolchain that
  `rust-toolchain.toml` pins builds `sakuya_interop` on Ubuntu 24.04, and the programs go onto the runner's
  endpoint image `martenseemann/quic-network-simulator-endpoint`, whose
  glibc is that of Ubuntu 24.04. Both base images are pinned by digest.
  `Dockerfile.dockerignore` keeps `target/` and `.cargo/` out of the build,
  so a local `.cargo/config.toml` does not patch the Git dependencies.
- `run_endpoint.sh`: the image's entry point. It sets up the routes through
  the simulator (`/setup.sh`) and starts the server or, once the simulator
  is ready, the client, as `ROLE` says.
- `run.sh`: checks out the runner at a fixed commit, adds sakuya to it and
  runs it between sakuya and one peer, in both roles.
- `summarize.py`: the Markdown matrix of the runner's results, and the
  results as one result in the format of the runner's web pages.
- `pages.py`: the static site of the runner's web pages, changed to work
  from a subdirectory, with the results and logs of a run and the results of
  earlier ones.
- `wrangler.jsonc`: the Cloudflare Worker that serves the site, static
  assets only, from `site/` in this directory, where the `deploy` job puts
  the site as `site/interop/`.
- `requirements.txt`: the runner's Python packages, pinned.

## Running

Prerequisites: docker with Docker Engine 28.1 or newer and Docker Compose
2.36 or newer, without `sudo`; tshark 4.5.0 or newer; Python 3.12 (as in the
upstream workflow) and git. The runner reads captures directly with tshark.

For a local check without Docker, install Bash and OpenSSL and run
`cargo test -p sakuya_interop --lib loopback` from the repository root.
It runs the HQ client and server over an in-memory network, checks the
packet versions and transport parameters, and compares the downloaded bytes.

To run the simulator from the repository root:

```sh
docker build -f verification/interop-runner/Dockerfile -t sakuya-interop:runner .

python3 -m venv target/runner-venv
target/runner-venv/bin/pip install -r verification/interop-runner/requirements.txt

export RUNNER_DIR=$PWD/target/quic-interop-runner
export OUT=$PWD/target/runner-out
export PYTHON=$PWD/target/runner-venv/bin/python

# sakuya against itself, then against quic-go in both roles
verification/interop-runner/run.sh sakuya
verification/interop-runner/run.sh quic-go

# fewer test cases
TESTS=handshake,transfer,v2 verification/interop-runner/run.sh quinn

# optional measurements (replace the earlier self-run in this output directory)
TESTS=goodput,crosstraffic verification/interop-runner/run.sh sakuya

# the matrix and the web pages
verification/interop-runner/summarize.py --results "$OUT/results" --run local --result "$OUT/result.json" \
  --implementations "$RUNNER_DIR/implementations_quic.json"
verification/interop-runner/pages.py logs "$OUT/logs" "$OUT/pages-logs"
verification/interop-runner/pages.py site --web "$RUNNER_DIR/web" --result "$OUT/result.json" \
  --logs "$OUT/pages-logs" --out "$OUT/site"
(cd "$OUT/site" && python3 -m http.server 8000)   # http://localhost:8000/
```

The runner uses fixed container names (`sim`, `server`, `client`, and for
`crosstraffic` also `iperf_server` and `iperf_client`), so only one
run at a time can use a docker daemon; `run.sh` stops when they are
running. It writes temporary files under `/tmp`.

## On GitHub's hosted runners

The jobs run on `ubuntu-24.04`. The pinned runner uses a newer Ubuntu
image, so the Docker and tshark installation steps differ.

- The hosted image's Docker Engine (28.0.4) is older than the runner's
  `docker-compose.yml` needs, so the job installs 28.3.0 with
  `docker/setup-docker-action`, before loading any image.
- The runner's networks have IPv6, for which the job loads
  `ip6table_filter`; the simulator needs `NET_ADMIN`, which the compose file
  grants and the hosted runners allow.
- tshark comes from the Wireshark stable PPA, which carries only its latest
  release, so its version is not pinned; the job checks that it is 4.5.0 or
  newer. The `image` job fetches its packages from the PPA once, retrying
  when Launchpad answers 503, and hands them to the runner jobs as the
  artifact `tshark-debs`; sixteen jobs fetching from the PPA at once had half
  of them refused.
- A runner job that fails leaves its peer without results in the matrix; the
  summary and the web pages are still made from the other jobs.
- The peers run in parallel jobs, at most eight at once (`max-parallel`),
  so that the other workflows keep some of the 20 jobs a public repository
  on the Free plan can run at once; with sakuya against itself there are
  18 jobs, in three rounds. On a developer machine an earlier set of twelve cases
  took about 5 minutes for one server and client (sakuya and quic-go, either
  way round), and `handshake` and `transfer` in both roles about 80 seconds
  for each peer. Hosted runners are slower and each job first installs
  Docker and tshark and loads the images, so a job should take some 15 to
  30 minutes and a whole run, with building the image, one to two hours.
  These are estimates for that earlier set.
- Logs: most pairs of `handshake` and `transfer` left 20 to 120 MB, but
  haproxy's server log of one `transfer` was about 450 MB, so its job may
  come near the hosted runner's free disk with the full set of test cases. The
  job compresses files larger than 50 MB with zstd before uploading them. Test cases
  under loss and corruption can fail now and then on a slow runner; the
  matrix shows each run as it came out.
