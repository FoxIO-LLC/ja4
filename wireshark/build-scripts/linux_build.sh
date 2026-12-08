#!/bin/bash
# Copyright (c) 2024, FoxIO, LLC.
# All rights reserved.
# Patent Pending
# JA4 is Open-Source, Licensed under BSD 3-Clause
# JA4+ (JA4S, JA4H, JA4L, JA4X, JA4SSH, JA4T) are licenced under the FoxIO License 1.1. For full license text, see the repo root.

set -euo pipefail

version=${1:?Usage: ./linux_build.sh <Wireshark release tag, e.g. v5.0.0>}
cd -- "$(dirname -- "$0")"

if [[ ${JA4_SKIP_DEPS:-0} != 1 ]]; then
	if ! command -v apt-get >/dev/null 2>&1; then
		echo 'apt-get was not found. Install the build dependencies manually and rerun with JA4_SKIP_DEPS=1.' >&2
		exit 1
	fi
	# The upstream Debian setup also brings in Qt. Use the CLI dependencies here.
	sudo apt-get update
	sudo apt-get install -y --no-install-recommends \
		build-essential cmake flex ninja-build pkg-config python3 \
		libbrotli-dev libc-ares-dev libgcrypt20-dev libglib2.0-dev libgnutls28-dev \
		libnghttp2-dev libpcap-dev libpcre2-dev libspeexdsp-dev libxml2-dev \
		libxxhash-dev zlib1g-dev
fi

if [[ ! -d "$version" ]]; then
	git clone --branch "$version" --depth 1 https://gitlab.com/wireshark/wireshark.git "$version"
fi

git -C "$version" checkout --detach "refs/tags/$version"

rm -rf -- "$version/plugins/epan/ja4"
mkdir -p "$version/plugins/epan/ja4"
cp -R ../source/. "$version/plugins/epan/ja4/"

build="$version/build"
config=${CMAKE_BUILD_TYPE:-RelWithDebInfo}
cmake -S "$version" -B "$build" -G Ninja -DCMAKE_BUILD_TYPE="$config" \
	-DBUILD_wireshark=OFF -DCUSTOM_PLUGIN_SRC_DIR=plugins/epan/ja4
cmake --build "$build" --target ja4 tshark editcap copy_data_files

plugin=$(cat "$build/ja4-path-$config.txt")
test -f "$plugin"
echo "Your JA4 plugin is ready at $plugin"
