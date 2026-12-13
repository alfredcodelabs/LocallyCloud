#!/usr/bin/env bash
# Install CI build dependencies with a fresh APT index on each attempt.
set -euo pipefail

readonly max_attempts=3
apt=(env DEBIAN_FRONTEND=noninteractive apt-get
    -o Acquire::Retries=1
    -o Acquire::http::Timeout=20
    -o Acquire::https::Timeout=20)
if ((EUID != 0)); then
    apt=(sudo -n "${apt[@]}")
fi

for ((attempt = 1; attempt <= max_attempts; attempt++)); do
    phase=update
    if timeout --kill-after=10s 120s "${apt[@]}" update --error-on=any && {
        phase=install
        timeout --kill-after=10s 120s "${apt[@]}" install -y --no-install-recommends "$@"
    }; then
        exit 0
    else
        status=$?
    fi

    printf 'APT %s failed (exit %d, attempt %d/%d).\n' \
        "$phase" "$status" "$attempt" "$max_attempts" >&2
    if ((attempt < max_attempts)); then
        sleep "$((attempt * 5))"
    fi
done

exit "$status"
