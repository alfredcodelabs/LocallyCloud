#!/bin/sh
set -eu

[ "$#" -eq 1 ] && [ "$1" = "--version" ] || exit 1
IFS= read -r version < "$0.version"
printf '%s (PostgreSQL) %s\n' "${0##*/}" "$version"
