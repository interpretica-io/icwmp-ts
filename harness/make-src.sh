#!/bin/bash
# Copyright (C) 2026 Interpretica Unipessoal Lda
# SPDX-License-Identifier: Apache-2.0
#
# Source trees of the build set (decision D-11). Infrastructure, not test
# logic: it runs where the bbf/icwmp clone is, and leaves plain trees for
# harness/build-lab.sh. It changes no branch of the clone.
#
# Usage: make-src.sh <icwmp-clone> <out>
#
#   <out>/up      icwmp devel 17506f0, as published
#   <out>/fixed   icwmp 17506f0 with every branch of ICW_FIX merged in a
#                 temporary clone
#
# ICW_FIX in the environment replaces the branch list, so that a tree can
# carry one fix branch alone. A conflict stops the script. <out>/SOURCES
# lists the commits and the tree of each.
set -e
[ $# -eq 2 ] || { sed -n '6,17p' "$0"; exit 2; }
ICW=$(cd "$1" && pwd); OUT=$2
BASE=17506f0
ICW_FIX=${ICW_FIX-"aob/soap-namespace-prefix aob/cr-rate-limit aob/xml-rec-once aob/download-stall"}
TMP=$(mktemp -d)
trap 'rm -rf "$TMP"' EXIT
rm -rf "$OUT/up" "$OUT/fixed"
mkdir -p "$OUT/up" "$OUT/fixed"
git -C "$ICW" archive "$BASE" | tar -x -C "$OUT/up"
git clone -q "$ICW" "$TMP/c"
git -C "$TMP/c" checkout -q -b ts "$BASE"
for b in $ICW_FIX; do
    git -C "$TMP/c" fetch -q origin "$b:$b"
    git -C "$TMP/c" -c user.name=ts -c user.email=ts@localhost \
        merge -q --no-edit "$b"
done
git -C "$TMP/c" archive HEAD | tar -x -C "$OUT/fixed"
{
    echo "up     $(git -C "$ICW" rev-parse "$BASE")"
    echo "fixed  $(git -C "$TMP/c" rev-parse HEAD) = $BASE + $ICW_FIX"
} > "$OUT/SOURCES"
cat "$OUT/SOURCES"
