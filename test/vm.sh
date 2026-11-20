#!/bin/bash
# Boots the host kernel in a throwaway VM and runs SCRIPT [ARGS] there as root, in the repo directory.
# The host filesystem is read-only in the VM except the repo; /tmp is private to the VM.
set -e
repo=$(cd "$(dirname "$0")/.." && pwd)
export PATH=$HOME/.local/bin:$PATH
cd "$repo"
exec vng -r --user root --memory 1G --cpus 4 --rwdir "$repo" -- "PATH=$(printf %q "$PATH") $(printf '%q ' "$@")"
