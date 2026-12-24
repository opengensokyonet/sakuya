#!/bin/bash
# The entry point of sakuya's endpoint image. The runner sets ROLE,
# TESTCASE, REQUESTS, SSLKEYLOGFILE and QLOGDIR; the programs read them and
# end with exit code 127 for a test case they do not support.
set -e

# Runs the program `$1` and ends with its exit code. Bash stays the
# container's process 1 and passes SIGTERM on: the kernel does not deliver a
# signal without a handler to process 1, so docker would wait out its grace
# period, 10 s for each test case, and kill the program.
run() {
  "$1" &
  local pid=$! code=0
  trap 'kill -TERM "$pid" 2>/dev/null || true' TERM INT
  wait "$pid" || code=$?
  exit "$code"
}

# The endpoint image's routes through the network simulator.
/setup.sh

case "$ROLE" in
  server)
    run /sakuya-interop-server
    ;;
  client)
    # The simulator opens this port once it is ready.
    /wait-for-it.sh sim:57832 -s -t 30
    run /sakuya-interop-client
    ;;
  *)
    echo "unknown ROLE: $ROLE" >&2
    exit 1
    ;;
esac
