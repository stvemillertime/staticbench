#!/bin/sh
# Builds the YARA-X C library staticbench links, from source.
#
#   scripts/bootstrap-yarax.sh            the library with staticbench's
#                                         C API patch (what `make build`
#                                         and `make install` want)
#   scripts/bootstrap-yarax.sh --stock    the unpatched library as well
#                                         (what `make check` compares with)
#   scripts/bootstrap-yarax.sh --yr       yr as well, YARA-X's own
#                                         command-line tool (some tests
#                                         compare with what it prints)
#   scripts/bootstrap-yarax.sh --force    build again over an install
#
# It fetches YARA-X $YARAX_VERSION from GitHub, applies
# third_party/yara-x/0001-capi-module-outputs.patch and installs with
# cargo-c into $YARAX_FORK_PREFIX (default ~/.local/yara-x-fork); the
# stock one goes to $YARAX_PREFIX (default ~/.local/yara-x) and yr to
# $YARAX_FORK_PREFIX/bin, where the Makefile looks for it. The sources
# and the build are kept in $YARAX_SRC (default .build/yara-x-src).
# Nothing is installed outside those folders and nothing needs sudo.
set -eu

YARAX_VERSION=${YARAX_VERSION:-1.25.0}
YARAX_REPO=${YARAX_REPO:-https://github.com/VirusTotal/yara-x}
YARAX_PREFIX=${YARAX_PREFIX:-$HOME/.local/yara-x}
YARAX_FORK_PREFIX=${YARAX_FORK_PREFIX:-$HOME/.local/yara-x-fork}

here=$(cd "$(dirname "$0")/.." && pwd)
patch=$here/third_party/yara-x/0001-capi-module-outputs.patch
src=${YARAX_SRC:-$here/.build/yara-x-src}

stock=0
yr=0
force=0
for arg in "$@"; do
	case $arg in
	--stock) stock=1 ;;
	--yr) yr=1 ;;
	--force) force=1 ;;
	-h | --help)
		sed -n '2,20s/^# \{0,1\}//p' "$0"
		exit 0
		;;
	*)
		echo "bootstrap-yarax: unknown option $arg (see --help)" >&2
		exit 2
		;;
	esac
done

# rustup installs into ~/.cargo/bin and puts it on PATH in the shell's
# profile, which a shell that make started may not have read.
if ! command -v cargo >/dev/null 2>&1 && [ -x "$HOME/.cargo/bin/cargo" ]; then
	PATH=$HOME/.cargo/bin:$PATH
	export PATH
fi

# need NAME HOW: NAME is on PATH, or HOW says where to get it.
missing=0
need() {
	if ! command -v "$1" >/dev/null 2>&1; then
		echo "bootstrap-yarax: $1 is not installed: $2" >&2
		missing=1
	fi
}
need git "xcode-select --install (macOS) or your package manager"
need go "https://go.dev/dl/ or: brew install go"
need cargo "https://rustup.rs"
need pkg-config "brew install pkgconf (macOS) or your package manager"
if command -v cargo >/dev/null 2>&1 && ! sh -c 'cargo cinstall --version || exit 1' >/dev/null 2>&1; then
	if command -v cargo-cinstall >/dev/null 2>&1; then
		# It links the system's libgit2, and stops running when a package
		# manager replaces that with a newer one.
		echo "bootstrap-yarax: cargo-c is installed but does not run (a library it was built against has changed): cargo install cargo-c --locked --force" >&2
	else
		echo "bootstrap-yarax: cargo-c is not installed: cargo install cargo-c --locked" >&2
	fi
	missing=1
fi
[ "$missing" = 0 ] || exit 1

# installed PREFIX SYMBOL: PREFIX holds this version, and its header
# declares SYMBOL (empty for any).
installed() {
	pc=$1/lib/pkgconfig/yara_x_capi.pc
	[ -f "$pc" ] && [ -f "$1/lib/libyara_x_capi.a" ] || return 1
	grep -q "^Version: $YARAX_VERSION\$" "$pc" || return 1
	[ -z "$2" ] || grep -q "$2" "$1/include/yara_x.h"
}

# fetch DIR: a checkout of the release in DIR, as released. DIR is the
# script's own (under $YARAX_SRC), so changes in it are a patch applied by
# an earlier run.
fetch() {
	if [ ! -d "$1/.git" ]; then
		mkdir -p "$(dirname "$1")"
		git clone --quiet --depth 1 --branch "v$YARAX_VERSION" "$YARAX_REPO" "$1"
	fi
	# A checkout an earlier version made is shallow and has only its tag.
	git -C "$1" rev-parse --quiet --verify "refs/tags/v$YARAX_VERSION" >/dev/null ||
		git -C "$1" fetch --quiet --depth 1 origin tag "v$YARAX_VERSION"
	git -C "$1" checkout --quiet --force "v$YARAX_VERSION"
}

# build DIR PREFIX: the C library of the checkout in DIR, installed in
# PREFIX. Both builds share one target folder, so the second is short.
build() {
	echo "bootstrap-yarax: building YARA-X $YARAX_VERSION into $2 (several minutes the first time)"
	(cd "$1" && CARGO_TARGET_DIR="$src/target" cargo cinstall -p yara-x-capi --release --locked \
		--prefix="$2" --libdir="$2/lib")
}

if [ "$stock" = 1 ]; then
	if [ "$force" = 0 ] && installed "$YARAX_PREFIX" ""; then
		echo "bootstrap-yarax: YARA-X $YARAX_VERSION is already in $YARAX_PREFIX"
	else
		fetch "$src/stock"
		build "$src/stock" "$YARAX_PREFIX"
	fi
fi

if [ "$force" = 0 ] && installed "$YARAX_FORK_PREFIX" yrx_scanner_iter_module_outputs; then
	echo "bootstrap-yarax: patched YARA-X $YARAX_VERSION is already in $YARAX_FORK_PREFIX"
else
	fetch "$src/fork"
	git -C "$src/fork" apply "$patch"
	build "$src/fork" "$YARAX_FORK_PREFIX"
fi

# yr is built from the same checkout (the patch changes the C API only)
# and into the same target folder, after the library: the checkout then
# has the patch, which the next run's fetch takes out again.
if [ "$yr" = 1 ]; then
	if [ "$force" = 0 ] && [ "$("$YARAX_FORK_PREFIX/bin/yr" --version 2>/dev/null)" = "yara-x-cli $YARAX_VERSION" ]; then
		echo "bootstrap-yarax: yr $YARAX_VERSION is already in $YARAX_FORK_PREFIX/bin"
	else
		[ -d "$src/fork/.git" ] || fetch "$src/fork"
		echo "bootstrap-yarax: building yr $YARAX_VERSION into $YARAX_FORK_PREFIX/bin"
		(cd "$src/fork" && CARGO_TARGET_DIR="$src/target" cargo install --quiet --path cli --locked \
			--root "$YARAX_FORK_PREFIX" --no-track --force)
	fi
fi

echo "bootstrap-yarax: done. Next: make install"
