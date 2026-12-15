#!/usr/bin/env bash
#
# Copyright (c) 2026-present The Maza developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.

export LC_ALL=C.UTF-8

export CONTAINER_NAME=ci_native_maza_regression
export CI_IMAGE_NAME_TAG="mirror.gcr.io/ubuntu:24.04"
export PACKAGES="python3-zmq python3-pip libboost-dev libsqlite3-dev capnproto libcapnp-dev"
export PIP_PACKAGES="--break-system-packages pycapnp"
# NO_WALLET must stay UNSET: depends maps sqlite only to the empty-suffix
# wallet_packages_ variable, so "NO_WALLET=0" silently drops sqlite from
# depends while the toolchain file then hides the system libsqlite3-dev.
export DEP_OPTS=""
export GOAL="install"
export BITCOIN_CONFIG="\
  --preset=dev-mode \
  -DENABLE_WALLET=ON \
  -DSQLITE3_LIBRARY=/opt/data/cache/scratch/boost-sysroot/usr/lib/x86_64-linux-gnu/libsqlite3.a \
  -DENABLE_IPC=OFF \
  -DBUILD_TESTS=ON \
  -DBUILD_DAEMON=ON \
  -DMAZA_LOOPBACK_TEST_DAEMON=ON \
  -DBUILD_CLI=ON \
  -DREDUCE_EXPORTS=ON \
  -DWITH_EMBEDDED_ASMAP=OFF \
  -DWITH_USDT=OFF \
"
export RUN_UNIT_TESTS=true
export RUN_FUNCTIONAL_TESTS=true
export USE_MAZA_LOOPBACK_TEST_DAEMON=true
# Release policy caps standard transactions at v2. These upstream suites
# require v3 TRUC/anchor admission and are deferred to the next release.
export TEST_RUNNER_EXTRA="--exclude mempool_package_rbf --exclude mempool_truc --exclude wallet_anchor"
export TEST_RUNNER_TIMEOUT_FACTOR=1
