#!/bin/bash
# Copyright (C) 2026 Interpretica Unipessoal Lda
# SPDX-License-Identifier: Apache-2.0
#
# Source trees of the build set (decision D-11). Infrastructure, not test
# logic: it runs where the bbf/icwmp clone is, and leaves plain trees for
# harness/build-lab.sh. It changes no branch of the clone.
#
# Usage: make-src.sh <icwmp-clone> <sysmngr-clone> <out>
#
#   <out>/up              icwmp devel 17506f0, as published
#   <out>/fixed           icwmp 17506f0 with every branch of ICW_FIX merged
#                         in a temporary clone
#   <out>/sysmngr-up      system/sysmngr devel 2a8fdf0, as published
#   <out>/sysmngr-fixed   sysmngr 2a8fdf0 with SYSMNGR_FIX merged
#
# ICW_FIX and SYSMNGR_FIX in the environment replace the branch lists, so
# that a tree can carry one fix branch alone. A conflict stops the script. <out>/SOURCES
# lists the commits and the tree of each.
set -e
[ $# -eq 3 ] || { sed -n '6,20p' "$0"; exit 2; }
ICW=$(cd "$1" && pwd); SYS=$(cd "$2" && pwd); OUT=$3
ICW_FIX=${ICW_FIX-"aob/soap-namespace-prefix aob/cr-rate-limit aob/xml-rec-once aob/download-stall"}
SYSMNGR_FIX=${SYSMNGR_FIX-"aob/activate-args"}
TMP=$(mktemp -d)
trap 'rm -rf "$TMP"' EXIT
: > "$OUT/SOURCES" 2>/dev/null || { mkdir -p "$OUT"; : > "$OUT/SOURCES"; }

trees() {    # <clone> <base> <up dir> <fixed dir> <branches>
    local repo=$1 base=$2 up=$OUT/$3 fixed=$OUT/$4 c=$TMP/$3
    rm -rf "$up" "$fixed"
    mkdir -p "$up" "$fixed"
    git -C "$repo" archive "$base" | tar -x -C "$up"
    git clone -q "$repo" "$c"
    git -C "$c" checkout -q -b ts "$base"
    for b in $5; do
        git -C "$c" fetch -q origin "$b:$b"
        git -C "$c" -c user.name=ts -c user.email=ts@localhost \
            merge -q --no-edit "$b"
    done
    git -C "$c" archive HEAD | tar -x -C "$fixed"
    echo "$3  $(git -C "$repo" rev-parse "$base")" >> "$OUT/SOURCES"
    echo "$4  $(git -C "$c" rev-parse HEAD) = $base + $5" >> "$OUT/SOURCES"
}

trees "$ICW" 17506f0 up fixed "$ICW_FIX"
trees "$SYS" 2a8fdf0 sysmngr-up sysmngr-fixed "$SYSMNGR_FIX"
cat "$OUT/SOURCES"
