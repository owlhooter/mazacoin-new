#!/usr/bin/env bash
#
# Copyright (c) 2026-present The Maza developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or https://opensource.org/license/mit/.

export LC_ALL=C.UTF-8

export CONTAINER_NAME=ci_native_gui_smoke
export CI_IMAGE_NAME_TAG="mirror.gcr.io/ubuntu:24.04"
export PACKAGES="python3-zmq python3-pip libboost-dev qt6-base-dev qt6-tools-dev qt6-l10n-tools libqrencode-dev libsqlite3-dev"
export PIP_PACKAGES="--break-system-packages pycapnp"
# NO_WALLET must stay UNSET (see 00_setup_env_native_maza_regression.sh);
# NO_QR=0/NO_ZMQ=0 would likewise disable those depends packages.
export DEP_OPTS="NO_UPNP=1"
export GOAL="install"
export BITCOIN_CONFIG="\
  --preset=dev-mode \
  -DENABLE_WALLET=ON \
  -DENABLE_IPC=OFF \
  -DBUILD_GUI=ON \
  -DBUILD_GUI_TESTS=ON \
  -DWITH_QRENCODE=ON \
  -DWITH_DBUS=OFF \
  -DWITH_CCACHE=OFF \
  -DWITH_EMBEDDED_ASMAP=OFF \
  -DWITH_USDT=OFF \
"
export RUN_UNIT_TESTS=true
export RUN_FUNCTIONAL_TESTS=true
export TEST_RUNNER_TIMEOUT_FACTOR=3
export RUN_GUI_TESTS=true
