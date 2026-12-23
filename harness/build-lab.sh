#!/bin/bash
# Copyright (C) 2026 Interpretica Unipessoal Lda
# SPDX-License-Identifier: Apache-2.0
#
# Images of icwmp-ts (decision D-11). Infrastructure, not test logic: it
# runs once on the host of the IUT agent before the suite, and the
# deployment/install_manifest test checks what it left.
#
# Usage: build-lab.sh <src>
#
#   <src>  the output of harness/make-src.sh: up/, fixed/, sysmngr-up/
#          and sysmngr-fixed/
#
# Base: ICW_TS_BASE (default aob-icwmp-dut:22.04): Ubuntu 22.04 with the
# IOPSYS libraries of the map-controller builder stage, libmxml, libcurl,
# OpenSSL, and bbfdm (bbfdmd, dm-service, the core micro-service) and rpcd
# built from their devel branches, as the bbf/icwmp CI pulls them
# (decision D-12). Each image gets sysmngr built from the tree of its
# build with the options of the IOPSYS feed that the data model of the
# firmware images needs (FIRMWARE_IMAGE, VENDOR_EXTENSIONS,
# FWBANK_UBUS_SUPPORT and the status modules), icwmpd built with the defines of
# the CI (OPCONF, VENDOR_EXTN, SMM), the bbf plugin of the tree as the
# icwmp micro-service, the test files of the tree (test/files: the UCI
# file of cwmp, the rpcd stand-ins of network.interface), and these
# changes of /etc/config/cwmp:
#
#   cwmp.acs.url              http://ICW_TS_ACS:7547/, the ACS agent in
#                             its peer container on the DUT network (D-4)
#   cwmp.cpe.log_to_console   enable: the suite reads the log lines on
#                             the standard output of icwmpd (D-10)
#
# The image keeps only the micro-services the stand runs: core, icwmp and
# sysmngr (the services of ethmngr, netmngr and wifimngr have no daemon in
# the image, and bbfdmd waits for every service it lists).
#
#   ICW_TS_IMAGE:vuln-plain   upstream, the flags of the CI
#   ICW_TS_IMAGE:vuln-asan    upstream, ASan and UBSan
#   ICW_TS_IMAGE:fixed-plain  fix branches, the flags of the CI
#   ICW_TS_IMAGE:fixed-asan   fix branches, ASan and UBSan
set -e
[ $# -eq 1 ] || { sed -n '9,11p' "$0"; exit 2; }
SRC=$(realpath "$1")
BASE=${ICW_TS_BASE:-aob-icwmp-dut:22.04}
IMAGE=${ICW_TS_IMAGE:-aob-icwmp-ts}
ACS=${ICW_TS_ACS:-172.31.77.3}

CI="-DICWMP_ENABLE_OPCONF_SUPPORT -DICWMP_ENABLE_VENDOR_EXTN \
-DICWMP_ENABLE_SMM_SUPPORT"
# FORTIFY off under ASan: ASan checks the same accesses
SAN="-U_FORTIFY_SOURCE -D_FORTIFY_SOURCE=0 -fsanitize=address,undefined \
-fno-omit-frame-pointer"

SYSMNGR_OPTS="SYSMNGR_VENDOR_CONFIG_FILE=y SYSMNGR_MEMORY_STATUS=y \
SYSMNGR_PROCESS_STATUS=y SYSMNGR_SUPPORTED_DATA_MODEL=y \
SYSMNGR_FIRMWARE_IMAGE=y SYSMNGR_REBOOTS=y SYSMNGR_NETWORK_PROPERTIES=y \
SYSMNGR_VENDOR_EXTENSIONS=y SYSMNGR_FWBANK_UBUS_SUPPORT=y"

build_image() {    # <tree> <sysmngr tree> <asan|plain> <tag>
    local tree=$1 sys=$2 san=$3 tag=$4 cflags="-g -O1" ldflags="" name
    if [ "$san" = asan ]; then
        cflags="$cflags $SAN"
        ldflags="-fsanitize=address,undefined"
    fi
    name="icwmp-ts-build-$tag"
    docker rm -f "$name" >/dev/null 2>&1 || true
    docker run --name "$name" --log-driver none --cpus 2 \
        -v "$tree:/src/icwmp:ro" -v "$sys:/src/sysmngr:ro" "$BASE" bash -ec "
        rm -rf /tmp/s /tmp/b /tmp/p /tmp/m
        cp -r /src/sysmngr /tmp/m
        make -C /tmp/m/src \
            CFLAGS+='-DBBF_VENDOR_PREFIX=\\\"X_IOWRT_EU_\\\"' \
            $SYSMNGR_OPTS >/dev/null
        install -m 755 /tmp/m/src/sysmngr /usr/sbin/sysmngr
        mkdir -p /etc/sysmngr /etc/crontabs
        cp -r /src/icwmp /tmp/s
        # CMakeLists adds -Werror and defines BBF_VENDOR_PREFIX without
        # quotes: a warning of the sanitizer build must not stop it, and
        # the prefix comes from a header, as the OpenWrt package gives it
        sed -i -e 's/-Werror //' -e '/BBF_VENDOR_PREFIX/d' \
            /tmp/s/src/CMakeLists.txt /tmp/s/bbf_plugin/CMakeLists.txt
        echo '#define BBF_VENDOR_PREFIX \"X_IOWRT_EU_\"' > /tmp/vp.h
        mkdir /tmp/b && cd /tmp/b
        cmake -Wno-dev -DCMAKE_C_FLAGS='$cflags $CI -include /tmp/vp.h' \
            -DCMAKE_EXE_LINKER_FLAGS='$ldflags' /tmp/s/src >/dev/null
        make -j2 >/dev/null
        install -m 755 icwmpd /usr/sbin/icwmpd
        mkdir /tmp/p && cd /tmp/p
        cmake -Wno-dev -DCMAKE_C_FLAGS='-g -O1 -include /tmp/vp.h' \
            /tmp/s/bbf_plugin >/dev/null
        make -j2 >/dev/null
        install -m 644 libcwmpdm.so /usr/share/bbfdm/micro_services/icwmp.so
        cp -rf /tmp/s/test/files/* /
        rm -f /etc/bbfdm/services/ethmngr.json \
            /etc/bbfdm/services/netmngr.json \
            /etc/bbfdm/services/wifimngr.json
        mkdir -p /var/run/icwmpd /etc/icwmpd /var/log /var/run/ubus
        uci set cwmp.acs.url='http://$ACS:7547/'
        uci set cwmp.cpe.log_to_console=enable
        uci commit cwmp
        rm -rf /tmp/s /tmp/b /tmp/p /tmp/m /tmp/vp.h"
    docker commit -c 'CMD ["sleep", "infinity"]' "$name" "$IMAGE:$tag" \
        >/dev/null
    docker rm "$name" >/dev/null
    echo "built $IMAGE:$tag"
}

# ICW_TS_ONLY=vuln or fixed rebuilds the images of one build only
if [ "${ICW_TS_ONLY:-vuln}" = vuln ]; then
    build_image "$SRC/up" "$SRC/sysmngr-up" plain vuln-plain
    build_image "$SRC/up" "$SRC/sysmngr-up" asan  vuln-asan
fi
if [ "${ICW_TS_ONLY:-fixed}" = fixed ]; then
    build_image "$SRC/fixed" "$SRC/sysmngr-fixed" plain fixed-plain
    build_image "$SRC/fixed" "$SRC/sysmngr-fixed" asan  fixed-asan
fi
docker images "$IMAGE"
