#!/usr/bin/env python3
# Distributed under the MIT software license, see COPYING.
"""Replay MinotaurX activation on the digest-pinned Maza mainnet headers.

The state transitions mirror src/versionbits.cpp's
AbstractThresholdConditionChecker::GetStateFor and
VersionBitsConditionChecker::Condition for mainnet MinotaurX.
"""
import argparse
import hashlib
import struct
from pathlib import Path

HEADER_COUNT = 4_503_206
FIRST_HIVE_HEIGHT = 2_129_674
FIRST_HIVE_HASH = '51e255935922781e0b98c40ac831421f40a54fa8c27257a5ac0a85cb42800ebb'
FIRST_HIVE_PARENT = '0846a20287ee64c7f4f4966257239831b2d6f9ac419257a06bb46216ee58d633'
HEADER_SHA256 = '6fd4f501b8233ce2c540f4dd02c2cb0464ad970e4b35f9d8943f372a461756be'
PERIOD = 8064
THRESHOLD = 6048
BIT = 7
START_TIME = 1_644_645_600
TIMEOUT = 1_676_181_600
TOP_BITS = 0x20000000
TOP_MASK = 0xe0000000


def median_time_past(times):
    ordered = sorted(times)
    return ordered[len(ordered) // 2]


def replay(path):
    path = Path(path)
    if path.stat().st_size != HEADER_COUNT * 80:
        raise ValueError(f'expected {HEADER_COUNT * 80} header bytes, got {path.stat().st_size}')
    with path.open('rb') as stream:
        digest = hashlib.file_digest(stream, 'sha256').hexdigest()
    if digest != HEADER_SHA256:
        raise ValueError(f'header stream SHA256 mismatch: {digest}')

    periods = []
    recent_times = []
    signal_count = 0
    first_hive_header = None
    parent_hash = None
    with path.open('rb') as stream:
        for height in range(FIRST_HIVE_HEIGHT + 1):
            header = stream.read(80)
            if len(header) != 80:
                raise ValueError(f'truncated header at height {height}')
            version, = struct.unpack_from('<I', header)
            block_time, = struct.unpack_from('<I', header, 68)
            recent_times.append(block_time)
            if len(recent_times) > 11:
                recent_times.pop(0)
            if height and header[4:36] != parent_hash:
                raise ValueError(f'parent mismatch at height {height}')
            parent_hash = hashlib.sha256(hashlib.sha256(header).digest()).digest()
            if height == FIRST_HIVE_HEIGHT:
                first_hive_header = header
            if (version & TOP_MASK) == TOP_BITS and (version & (1 << BIT)):
                signal_count += 1
            if height % PERIOD == PERIOD - 1:
                periods.append((height, median_time_past(recent_times), signal_count))
                signal_count = 0

    target_hash = hashlib.sha256(hashlib.sha256(first_hive_header).digest()).digest()[::-1].hex()
    actual_parent_hash = first_hive_header[4:36][::-1].hex()
    if target_hash != FIRST_HIVE_HASH:
        raise ValueError(f'first-Hive block hash mismatch: {target_hash}')
    if actual_parent_hash != FIRST_HIVE_PARENT:
        raise ValueError(f'first-Hive parent hash mismatch: {actual_parent_hash}')

    state = 'DEFINED'
    transitions = []
    active_child_height = None
    last_boundary = (FIRST_HIVE_HEIGHT - 1) - (FIRST_HIVE_HEIGHT % PERIOD)
    for end_height, mtp, signals in periods:
        if end_height > last_boundary:
            break
        previous = state
        if state == 'DEFINED':
            if mtp >= START_TIME:
                state = 'STARTED'
        elif state == 'STARTED':
            if signals >= THRESHOLD:
                state = 'LOCKED_IN'
            elif mtp >= TIMEOUT:
                state = 'FAILED'
        elif state == 'LOCKED_IN':
            if end_height + 1 >= 0:  # mainnet min_activation_height is zero
                state = 'ACTIVE'
        if state != previous:
            transitions.append((previous, state, end_height, end_height + 1, mtp, signals))
            if state == 'ACTIVE':
                active_child_height = end_height + 1

    if state != 'ACTIVE':
        raise ValueError(f'MinotaurX is not active for first-Hive parent: {state}')
    return digest, transitions, active_child_height, state, actual_parent_hash


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('header_stream', help='height-ordered, digest-pinned 80-byte headers')
    args = parser.parse_args()
    digest, transitions, active_child, state, parent = replay(args.header_stream)
    print(f'header stream SHA256: {digest}')
    print(f'first-Hive parent hash at {FIRST_HIVE_HEIGHT - 1}: {parent}')
    print(f'MinotaurX: bit={BIT} period={PERIOD} threshold={THRESHOLD} start={START_TIME} timeout={TIMEOUT}')
    for old, new, boundary, child, mtp, signals in transitions:
        print(f'{old}->{new}: period-end={boundary} next-child={child} MTP={mtp} signals={signals}')
    print(f'first active child height: {active_child}')
    print(f'parent state for first-Hive block: {state}')


if __name__ == '__main__':
    main()
