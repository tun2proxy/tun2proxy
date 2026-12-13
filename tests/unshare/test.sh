#!/bin/sh
# Runs inside the client container. The admin command runs in the namespace created by
# `--unshare` and has no route to the web server other than through tun2proxy.
set -u

expected="tun2proxy-unshare-ok"
result=/tmp/unshare-result
rm -f "$result"

# The unshared namespace has no DNS of its own, so pass the proxy as an IP address.
proxy_ip=$(getent hosts proxy | awk '{ print $1; exit }')

tun2proxy-bin --proxy "socks5://$proxy_ip:1080" --dns virtual --setup --unshare -v info -- \
    sh -c "curl -sS --max-time 10 http://web:8080/ > $result.tmp 2>&1; mv $result.tmp $result" &
pid=$!

for _ in $(seq 1 30); do
    [ -f "$result" ] && break
    if ! kill -0 "$pid" 2>/dev/null; then
        echo "FAIL: tun2proxy exited before the command finished"
        exit 1
    fi
    sleep 1
done

# Don't wait for tun2proxy to exit: the container is torn down once this script finishes.
kill "$pid" 2>/dev/null

if [ ! -f "$result" ]; then
    echo "FAIL: timed out waiting for the command"
    exit 1
fi

actual=$(cat "$result")
if [ "$actual" != "$expected" ]; then
    echo "FAIL: expected '$expected', got '$actual'"
    exit 1
fi

echo "PASS: received '$actual' through tun2proxy --unshare --setup"
