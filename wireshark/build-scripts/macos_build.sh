#!/bin/bash
# Copyright (c) 2024, FoxIO, LLC.
# All rights reserved.
# Patent Pending
# JA4 is Open-Source, Licensed under BSD 3-Clause
# JA4+ (JA4S, JA4H, JA4L, JA4X, JA4SSH, JA4T) are licenced under the FoxIO License 1.1. For full license text, see the repo root.

set -euo pipefail

version=${1:?Usage: ./macos_build.sh <Wireshark release tag, e.g. v5.0.0>}
cd -- "$(dirname -- "$0")"

if [[ ! -d "$version" ]]; then
	git clone --branch "$version" --depth 1 https://gitlab.com/wireshark/wireshark.git "$version"
fi

git -C "$version" checkout --detach "refs/tags/$version"

if [[ ${JA4_SKIP_DEPS:-0} != 1 ]]; then
	setup=tools/os_setup/macos-setup-brew.sh
	if [[ ! -x "$version/$setup" ]]; then
		setup=tools/macos-setup-brew.sh
	fi
	(cd "$version" && "./$setup" pkgconf brotli c-ares glib gnutls libgcrypt libnghttp2 libxml2 pcre2 speexdsp xxhash)
fi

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
mkdir -p ../../ja4-plugin
cp "$plugin" ../../ja4-plugin/
echo "Your JA4 plugin is ready at $plugin"
