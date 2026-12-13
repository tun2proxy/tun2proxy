#!/bin/bash
#
# Runs the integration tests in the Docker Compose environment defined in tests/compose.yaml,
# which provides HTTP, SOCKS4 and SOCKS5 proxies and a web server only reachable through them.
#
# Run as follows (with permission to access the Docker daemon):
# ./run-tests.sh

SCRIPT_DIR="$(dirname "$0")"
COMPOSE=(docker compose -f "$SCRIPT_DIR/compose.yaml")

# In GitHub Actions, let the tests write the outcome of each test to the job summary.
if [ "${GITHUB_ACTIONS:-}" = "true" ] && [ -f "${GITHUB_STEP_SUMMARY:-}" ]; then
    COMPOSE+=(-f "$SCRIPT_DIR/compose.github-actions.yaml")
fi

"${COMPOSE[@]}" up --build --abort-on-container-exit --exit-code-from tests
status=$?
"${COMPOSE[@]}" down -t 1
exit $status
