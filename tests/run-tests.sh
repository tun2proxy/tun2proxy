#!/bin/bash
#
# Runs the integration tests in the Docker Compose environment defined in tests/compose.yaml,
# which provides HTTP, SOCKS4 and SOCKS5 proxies and a web server only reachable through them.
#
# Run as follows (with permission to access the Docker daemon):
# ./run-tests.sh
#
# To run the performance tests defined in tests/compose.performance.yaml instead, which compare
# tun2proxy to tun2socks and hev-socks5-tunnel:
# ./run-tests.sh performance
#
# The performance tests only require Docker with the Compose plugin. The results of both are printed to
# the terminal and, in GitHub Actions, additionally written to the job summary.
#
# The performance tests fail if a tool does not start or a transfer fails, but not because something is
# slow. Their numbers depend on the machine and on what else it does, so only compare those of the same
# run. They take about 25 minutes, most of which is for the files of 20 GB. To leave these out:
# FILE_SIZES=256M ./run-tests.sh performance

SCRIPT_DIR="$(dirname "$0")"
case "${1:-}" in
    '') COMPOSE_FILE=compose.yaml ;;
    performance) COMPOSE_FILE=compose.performance.yaml ;;
    *)
        echo "Usage: $0 [performance]" >&2
        exit 2
        ;;
esac
COMPOSE=(docker compose -f "$SCRIPT_DIR/$COMPOSE_FILE")

# In GitHub Actions, let the tests write the outcome of each test to the job summary.
if [ "${GITHUB_ACTIONS:-}" = "true" ] && [ -f "${GITHUB_STEP_SUMMARY:-}" ]; then
    COMPOSE+=(-f "$SCRIPT_DIR/compose.github-actions.yaml")
fi

"${COMPOSE[@]}" up --build --abort-on-container-exit --exit-code-from tests
status=$?
"${COMPOSE[@]}" down -t 1
exit $status
