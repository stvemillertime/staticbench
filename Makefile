.PHONY: check check-fork check-public build bin install bootstrap bootstrap-dev vet lint test race golden bench fuzz gate gate-index gate-perf profiles gate-m2 gate-m3a gate-m3b gate-m3b-scout gate-m3b-lib gate-m4 gate-m5 examples

# YARA-X C library. `make bootstrap` builds it from source
# (scripts/bootstrap-yarax.sh): YARA-X 1.25.0 with staticbench's C API
# patch (third_party/yara-x), which adds yrx_scanner_iter_module_outputs,
# into YARAX_FORK_PREFIX. `make bootstrap-dev` builds the unpatched
# library too, into YARAX_PREFIX. The tests, vet and lint use the stock
# library (what a stock install has) when it is installed, else the patched one,
# which is a superset; check-fork tests the patched one's own code. The
# staticbench binary is the patched library's (build tag yrx_fork) when it
# is installed, else the stock one: module
# outputs then come from one C call per scan, not a yr dump process per
# file. `staticbench version` says which it is. FORK=0 forces the stock
# binary.
YARAX_PREFIX ?= $(HOME)/.local/yara-x
YARAX_FORK_PREFIX ?= $(HOME)/.local/yara-x-fork
FORK ?= $(if $(wildcard $(YARAX_FORK_PREFIX)/lib/pkgconfig/yara_x_capi.pc),1,0)
YARAX_TEST_PREFIX := $(if $(wildcard $(YARAX_PREFIX)/lib/pkgconfig/yara_x_capi.pc),$(YARAX_PREFIX),$(YARAX_FORK_PREFIX))
export PKG_CONFIG_PATH := $(YARAX_TEST_PREFIX)/lib/pkgconfig$(if $(PKG_CONFIG_PATH),:$(PKG_CONFIG_PATH))
export YARAX_PREFIX YARAX_FORK_PREFIX

# A test binary links the shared library. On macOS the library's own name
# is its full path. On Linux the loader has to be told the folder, and
# the test binary says it itself (an rpath): the scan worker the tests
# start is that binary again with a scrubbed environment, so
# LD_LIBRARY_PATH would not reach it. Only the targets that run tests get
# it; the staticbench binary is static and has none.
ifeq ($(shell uname -s),Linux)
test race golden bench fuzz: export CGO_LDFLAGS := -Wl,-rpath,$(YARAX_TEST_PREFIX)/lib $(or $(CGO_LDFLAGS),-O2 -g)
check-fork: export CGO_LDFLAGS := -Wl,-rpath,$(YARAX_FORK_PREFIX)/lib $(or $(CGO_LDFLAGS),-O2 -g)
endif

# yr, YARA-X's command-line tool, is what a build without the patch reads
# module outputs with, and what some tests compare the C API with; they
# skip without it. `make bootstrap-dev` builds it into the patched
# library's folder, and it is found there when PATH has none.
ifneq ($(wildcard $(YARAX_FORK_PREFIX)/bin/yr),)
export PATH := $(PATH):$(YARAX_FORK_PREFIX)/bin
endif

# The binary links the YARA-X library statically, so it runs wherever it
# is copied and loads nothing from the folder it was built against.
# cargo-c installs a shared and a static library side by side and the
# linker takes the shared one, so the binary is linked with a folder that
# holds the static archive alone (BIN_LIB) first in the linker's search
# path, and with the upstream binding's static_link tag, which asks
# pkg-config for what the archive itself needs. The folder goes in
# CGO_LDFLAGS because Go's build cache knows that variable and does not
# know what pkg-config answered: without it a package compiled against
# one library is reused for the other. The folder's name ends in the
# archive's checksum, so a library that was built again is linked again.
# Checked on macOS 27.2 on Nov 30
# 2026: `otool -L staticbench` then lists only libSystem, libiconv,
# libresolv, CoreFoundation and Security. STATIC=0 links the shared
# library. The tests link the shared one either way: a test binary is not
# copied anywhere.
STATIC ?= 1
BUILD_DIR := $(CURDIR)/.build
comma := ,
BIN_PREFIX := $(if $(filter 1,$(FORK)),$(YARAX_FORK_PREFIX),$(YARAX_PREFIX))
BIN_TAGS := $(if $(filter 1,$(FORK)),yrx_fork)
ifeq ($(STATIC),1)
BIN_LIB := $(BUILD_DIR)/lib/$(if $(filter 1,$(FORK)),fork,stock)
BIN_TAGS := $(if $(BIN_TAGS),$(BIN_TAGS)$(comma))static_link
else
BIN_LIB := $(BIN_PREFIX)/lib
endif

# Where `make install` puts the program: PREFIX/bin. OUT is the file bin
# writes: `make bin OUT=~/.local/bin/staticbench-dirty` is a build of
# a branch to try beside the installed one.
OUT ?= ./staticbench
PREFIX ?= $(HOME)/.local

# check is the gate: there is no CI. test runs
# the budget tests; race runs everything again under the race detector,
# where the budget tests skip (internal/racebuild).
check: build vet lint check-public test race examples

# check-public is the leak scan (tools/checkpublic): no tracked file may
# hold a home directory with a name in it, the sample folder, a machine's
# name, a personal e-mail address or a sha256 that tools/checkpublic/allow.txt
# does not list, nor anything .check-public.deny names. That file is never
# committed (it would be the leak): a user name, host names, private tools'
# names and the names of malware from real work, one expression on a line.
check-public:
	@go run ./tools/checkpublic

# Go's ./... skips testdata/, so the fixture generators are named explicitly.
PKGS := ./... ./testdata/gen/... ./testdata/fakefloss/... ./testdata/fakeplugin/... ./testdata/fakewasm/... ./testdata/fakeagent/...

# build compiles every package and then the binary. bin is the binary
# alone: all that somebody who only wants to use staticbench needs.
build:
	go build $(PKGS)
	@$(MAKE) --no-print-directory bin

bin:
ifeq ($(STATIC),1)
	@set -e; lib=$(BIN_LIB)-$$(cksum < $(BIN_PREFIX)/lib/libyara_x_capi.a | tr ' ' '-'); \
	mkdir -p $$lib; ln -sf $(BIN_PREFIX)/lib/libyara_x_capi.a $$lib/libyara_x_capi.a; \
	set -x; PKG_CONFIG_PATH=$(BIN_PREFIX)/lib/pkgconfig CGO_LDFLAGS="-L$$lib $(or $(CGO_LDFLAGS),-O2 -g)" \
		go build -tags $(BIN_TAGS) -o $(OUT) ./cmd/staticbench
else
	PKG_CONFIG_PATH=$(BIN_PREFIX)/lib/pkgconfig CGO_LDFLAGS="-L$(BIN_LIB) $(or $(CGO_LDFLAGS),-O2 -g)" \
		go build $(if $(BIN_TAGS),-tags $(BIN_TAGS)) -o $(OUT) ./cmd/staticbench
endif
	$(OUT) version

install: bin
	install -d $(PREFIX)/bin
	install -m 0755 $(OUT) $(PREFIX)/bin/staticbench
	@echo "installed $(PREFIX)/bin/staticbench"

# bootstrap builds the YARA-X C library the binary links; bootstrap-dev
# builds the unpatched one and yr as well, for make check.
bootstrap:
	scripts/bootstrap-yarax.sh

bootstrap-dev:
	scripts/bootstrap-yarax.sh --stock --yr

# On an Apple Silicon Mac vet runs for Intel too: it type-checks the cgo
# code with the library's headers and links nothing, so it needs no Intel
# build of YARA-X. It is what keeps the Intel build compiling.
vet:
	go vet $(PKGS)
ifeq ($(shell uname -sm),Darwin arm64)
	GOARCH=amd64 CGO_ENABLED=1 go vet $(PKGS)
endif

lint:
	golangci-lint run $(PKGS)

test:
	go test $(PKGS)

# race is go test -race over the same packages, about 5 minutes on the
# build machine (16 cores; cmd/staticbench and internal/tui are the long
# ones). The budget tests skip under it
# (racebuild.On), since the race detector's slowdown and shadow memory
# make a time or memory budget meaningless; test has timed them.
# RACE_TIMEOUT is one package's limit: go test's own ten minutes is not
# enough for internal/tui on a machine with three or four cores.
RACE_TIMEOUT ?= 30m
race:
	go test -race -timeout $(RACE_TIMEOUT) $(PKGS)

# check-fork runs the yarax package against the forked C library, including
# the capi vs yr dump parity tests (module outputs and features evidence).
check-fork: export PKG_CONFIG_PATH := $(YARAX_FORK_PREFIX)/lib/pkgconfig
check-fork:
	go vet -tags yrx_fork ./internal/engine/yarax/ ./internal/engine/adapters/
	golangci-lint run --build-tags yrx_fork ./internal/engine/yarax/ ./internal/engine/adapters/
	go test -tags yrx_fork ./internal/engine/yarax/ ./internal/engine/adapters/

# gate runs the M0 and M1 gate tests (bench/gate_test.go, gate_m1_test.go)
# against the real staticbench home: the analyzed corpora, index.db, the
# store, the prod rule set and the current chaff build.
# GATE_FILE names a real PE; it is mapped read-only and
# parsed, never executed. make check runs only the synthetic dry run.
GATE_FILE ?=
GATE_RUNS ?= 10
gate:
	@test -n "$(GATE_FILE)" || { echo "usage: make gate GATE_FILE=/path/to/real.exe [GATE_RUNS=10]"; exit 2; }
	STATICBENCH_GATE_FILE="$(GATE_FILE)" STATICBENCH_GATE_HOME=1 STATICBENCH_GATE_CHAFF=1 STATICBENCH_GATE_RUNS=$(GATE_RUNS) \
		go test -count=1 -timeout 30m -run 'TestGate' -v ./bench/

# gate-index runs the real-index budget tests (bench/rv_storage_test.go)
# on GATE_INDEX, a copy of a real index.db: never the
# live home's. Each test clones the copy (APFS clonefile) so its pages are
# cold. GATE_KEYS is a picks file (go run ./tools/storeproto pick) made
# from the copy before migration 0007, whose lone keys keep no text;
# GATE_FILE a real sample for the cold reopen (mapped read-only).
GATE_INDEX ?=
GATE_KEYS ?=
GATE_CHAFF_COPY ?=
gate-index:
	@test -n "$(GATE_INDEX)" || { echo "usage: make gate-index GATE_INDEX=/path/to/copy/of/index.db"; exit 2; }
	STATICBENCH_GATE_INDEX="$(GATE_INDEX)" STATICBENCH_GATE_KEYS="$(GATE_KEYS)" STATICBENCH_GATE_FILE="$(GATE_FILE)" \
		go test -count=1 -timeout 30m -run 'RealIndex' -v ./bench/

# gate-perf runs the R3 budget tests (bench/rv_perf_budget_test.go):
# key to frame through the program, the sweep of an
# unchanged corpus, a 500 MB file's frames and heap, an unchanged frame's
# allocations; with GATE_CHAFF_COPY (a copy of a real chaff/ folder,
# never the live home's), the cold chaff open; and with GATE_INDEX (a
# copy of a real index.db), the cold prevalence of real samples' keys
# (the gate-index tests). Skipped tests stay skipped until their fix
# branches. The pty harness over the real binary is tools/keylat (its
# doc comment says how to run it).
gate-perf:
	STATICBENCH_GATE_CHAFF_COPY="$(GATE_CHAFF_COPY)" STATICBENCH_GATE_INDEX="$(GATE_INDEX)" STATICBENCH_GATE_KEYS="$(GATE_KEYS)" \
		go test -count=1 -timeout 60m -run 'TestRVPERF|RealIndex|TestStorageLargeFileCached' -v ./bench/

# profiles writes the R3 CPU, allocation and block profiles of the listed
# paths (bench/rv_perf_test.go) to PROFILE_DIR. The binary's own profiles
# come from a `-tags perfprobe` build (cmd/staticbench/perfprobe.go).
PROFILE_DIR ?= /tmp/staticbench-profiles
profiles:
	STATICBENCH_PROFILE_DIR="$(PROFILE_DIR)" go test -count=1 -timeout 30m -run 'TestRVPerfProfiles' -v ./bench/

# gate-m2 runs the M2 loop (bench/gate_m2_test.go, TestGateM2Loop) on the
# real home: GATE_CART names a cart file;
# its sample is opened with the real engines, its evidence goes into the
# cart, the wizard tests the rule over both corpora and P commits it to
# prod with its test and indexes it. It commits to the real prod rule set.
# Samples are mapped read-only and scanned, never executed. make check
# runs only the synthetic loop (TestGateM2Synthetic).
GATE_CART ?=
gate-m2:
	@test -n "$(GATE_CART)" || { echo "usage: make gate-m2 GATE_CART=/path/to/cart.txt"; exit 2; }
	STATICBENCH_GATE_M2=1 STATICBENCH_GATE_CART="$(GATE_CART)" \
		go test -count=1 -timeout 60m -run 'TestGateM2Loop' -v ./bench/

# gate-m3a runs the M3a gate (bench/gate_m3a_test.go)
# on the real home: TestGateM3aCode, the library pass over
# GATE_CODE_FILES (':'-separated real binaries, any format; default
# GATE_FILE), and TestGateM3aLoop, the exit criteria through the App on
# GATE_FILE, a real x64 PE: YARA-X hits to their functions, imports to
# their callers, and g c's masked rule over both corpora. GATE_FUNC (a
# hex VA) picks g c's function. Samples are mapped read-only and parsed
# or scanned, never executed; the gate's code rules live in a temporary
# copy of the rule sets, and nothing is committed or indexed. make check
# runs only the synthetic dry run (TestGateM3aSynthetic).
GATE_CODE_FILES ?=
GATE_FUNC ?=
gate-m3a:
	@test -n "$(GATE_FILE)" || { echo "usage: make gate-m3a GATE_FILE=/path/to/real.exe [GATE_CODE_FILES=a:b:c] [GATE_FUNC=0x1400…] [GATE_RUNS=5]"; exit 2; }
	STATICBENCH_GATE_M3A=1 STATICBENCH_GATE_FILE="$(GATE_FILE)" STATICBENCH_GATE_CODE_FILES="$(GATE_CODE_FILES)" \
		STATICBENCH_GATE_FUNC="$(GATE_FUNC)" STATICBENCH_GATE_RUNS=$(GATE_RUNS) \
		go test -count=1 -timeout 60m -run 'TestGateM3a(Code|Loop)' -v ./bench/

# gate-m3b runs the M3b gate (bench/gate_m3b_test.go)
# on the real home through the App: TestGateM3bDerived makes
# GATE_RECIPE's derived buffer from GATE_FILE, a real packed sample, and
# checks that it is scanned and cited in its case; TestGateM3bCluster
# opens GATE_CLUSTER_FILE, a member of the cluster GATE_CLUSTER_KEY's
# pivot lists, and takes the commonality finder's rows through the cart
# and the cluster template to a wizard test over both corpora.
# gate-m3b-scout lists the derived-buffer candidates among the malware
# PEs (and checks every aPLib container against its header's CRC);
# gate-m3b-lib runs the library passes (TLSH buckets, the document
# parsers and the similarity hashes over the real corpus). Samples are
# mapped read-only and parsed or scanned, never executed. Nothing is
# written to the home: rule sets are a temporary copy, cases go to a
# temporary directory (copied to GATE_OUT), and nothing is cached,
# probed, indexed or published. make check runs only the synthetic dry
# run (TestGateM3bSynthetic).
GATE_RECIPE ?=
GATE_CLUSTER_FILE ?=
GATE_CLUSTER_KEY ?=
GATE_OUT ?=
gate-m3b:
	@test -n "$(GATE_FILE)$(GATE_CLUSTER_FILE)" || { echo "usage: make gate-m3b GATE_FILE=/path/to/packed.exe GATE_RECIPE='slice(…) | aplib' GATE_CLUSTER_FILE=/path/to/member.exe GATE_CLUSTER_KEY='feature:pe.pdb_path=…' [GATE_OUT=dir]"; exit 2; }
	STATICBENCH_GATE_M3B=1 STATICBENCH_GATE_FILE='$(GATE_FILE)' STATICBENCH_GATE_RECIPE='$(GATE_RECIPE)' \
		STATICBENCH_GATE_CLUSTER_FILE='$(GATE_CLUSTER_FILE)' STATICBENCH_GATE_CLUSTER_KEY='$(GATE_CLUSTER_KEY)' STATICBENCH_GATE_OUT='$(GATE_OUT)' \
		go test -count=1 -timeout 90m -run 'TestGateM3b(Derived|Cluster)$$' -v ./bench/

gate-m3b-scout:
	STATICBENCH_GATE_M3B_SCOUT=1 go test -count=1 -timeout 60m -run 'TestGateM3bScout' -v ./bench/

gate-m3b-lib:
	STATICBENCH_GATE_M3B=1 go test -count=1 -timeout 90m -run 'TestGateM3b(Near|Formats|Hashes)$$' -v ./bench/

# examples checks examples/plugins: a view, an
# engine and a WebAssembly transform, each a Go module of its own that
# imports nothing of staticbench, so ./... does not reach them. Each is
# formatted, vetted, linted and built in its own folder; nothing is left
# there. TestGateM5Synthetic (in test) installs and runs them.
EXAMPLES := examples/plugins
examples:
	@for d in entropy-map hidden-pe; do \
		echo "examples: $$d"; \
		(cd $(EXAMPLES)/$$d && test -z "$$(gofmt -l .)" && GOWORK=off go vet ./... \
			&& GOWORK=off golangci-lint run -c $(CURDIR)/.golangci.yml ./... \
			&& GOWORK=off go build -o /dev/null .) || exit 1; \
	done
	@echo "examples: xtea (wasip1)"
	@cd $(EXAMPLES)/xtea && test -z "$$(gofmt -l .)" && GOWORK=off GOOS=wasip1 GOARCH=wasm go vet ./... \
		&& GOWORK=off GOOS=wasip1 GOARCH=wasm golangci-lint run -c $(CURDIR)/.golangci.yml ./... \
		&& GOWORK=off GOOS=wasip1 GOARCH=wasm CGO_ENABLED=0 go build -o /dev/null .

# gate-m4 runs the M4 gate (bench/gate_m4_test.go)
# on the real home: GATE_FILE and GATE_FILE2 are two samples
# that share a function (two builds of the same code); the App opens both
# and asks the agent about a string, a hex selection, a Structure node
# and the shared function, from the menu and the toolbar's Ask; flags
# H1 with [flag], challenges it, keeps the function's answer and finds it
# in GATE_FILE2 with no request, edits the function prompt in Settings,
# and asks for a rule, a recipe and a plugin. The CLI is the fake
# (testdata/fakeagent, as claude, codex and antigravity) unless GATE_AGENT
# names the analyst's own (one that is offered, as config.toml has it): the live
# run, which sends the packets to the model and costs what the CLI
# reports. GATE_DECODE_FILE, optional, is a third sample that carries
# encoded data (Base64 or hex text): recipe help is asked there, since a
# model rightly proposes no recipe for plain code. GATE_STEP=plugin runs
# plugin help alone (a live retry of the last step). With GATE_OUT, a live
# run keeps each CLI run's event stream in GATE_OUT/trace-<cli>/.
# Everything the gate writes (replay cache, kept answers,
# prompts, drafts, cases, ui.toml) is in a temporary home that links to
# the real one; samples are mapped read-only and parsed, never executed.
# make check runs the same with the fake on a generated home
# (TestGateM4Synthetic).
GATE_FILE2 ?=
GATE_AGENT ?=
GATE_DECODE_FILE ?=
GATE_STEP ?=
gate-m4:
	@test -n "$(GATE_FILE)" -a -n "$(GATE_FILE2)" || { echo "usage: make gate-m4 GATE_FILE=/path/to/sample GATE_FILE2=/path/to/sibling [GATE_AGENT=claude|codex|antigravity] [GATE_DECODE_FILE=/path/to/encoded] [GATE_OUT=dir]"; exit 2; }
	STATICBENCH_GATE_M4=1 STATICBENCH_GATE_FILE='$(GATE_FILE)' STATICBENCH_GATE_FILE2='$(GATE_FILE2)' \
		STATICBENCH_GATE_AGENT='$(GATE_AGENT)' STATICBENCH_GATE_DECODE_FILE='$(GATE_DECODE_FILE)' STATICBENCH_GATE_STEP='$(GATE_STEP)' STATICBENCH_GATE_OUT='$(GATE_OUT)' \
		go test -count=1 -timeout 120m -run 'TestGateM4$$' -v ./bench/

# gate-m5 runs the M5 gate (bench/gate_m5_test.go)
# on the real home: the three plugins of examples/plugins are
# built in their own modules, installed and switched on in a temporary
# home that reads the real one (index.db, the store, the rule sets and
# the chaff build are links; plugins, ui.toml, the cache and cases are
# the gate's), the built binary prints `triage GATE_FILE --json`, and the
# App opens the same file: the records, the prevalence and the gaps must
# be the same, the view plugin's tab must draw the file and jump in Hex,
# and the WebAssembly transform must run in a recipe. GATE_FILE is any
# sample (a store file); it is mapped read-only, parsed, scanned and
# read by the three example plugins, never executed. Nothing is written
# to the real home. make check runs the same on a generated home
# (TestGateM5Synthetic).
gate-m5:
	@test -n "$(GATE_FILE)" || { echo "usage: make gate-m5 GATE_FILE=/path/to/sample [GATE_OUT=dir]"; exit 2; }
	STATICBENCH_GATE_M5=1 STATICBENCH_GATE_FILE='$(GATE_FILE)' STATICBENCH_GATE_OUT='$(GATE_OUT)' \
		go test -count=1 -timeout 60m -run 'TestGateM5$$' -v ./bench/

golden:
	go test -run TestGolden ./...

bench:
	go test -bench . ./bench/

# fuzz runs every fuzz target of the module for FUZZTIME each. The list
# is read from the code (tools/fuzztargets: every func FuzzX(f *testing.F)
# in a test file of PKGS), so a new target cannot be left out;
# the tool fails on a Fuzz function it
# cannot read as a target, and its test checks it against a plain scan.
# FUZZ, a grep -E pattern over "<package> <name>", runs some of them
# (make fuzz FUZZ=derive/transform FUZZTIME=10m: R4's decompressors).
FUZZTIME ?= 60s
FUZZ ?= .
fuzz:
	@set -e; list=$$(go run ./tools/fuzztargets | grep -E '$(FUZZ)' || true); \
	test -n "$$list" || { echo "fuzz: no target matches $(FUZZ)"; exit 1; }; \
	n=$$(echo "$$list" | wc -l | tr -d ' '); i=0; \
	echo "$$list" | while read -r pkg name; do \
		i=$$((i+1)); echo "fuzz $$i/$$n: $$pkg $$name ($(FUZZTIME))"; \
		go test -run '^$$' -fuzz "^$$name\$$" -fuzztime $(FUZZTIME) "$$pkg" || { echo "fuzz: $$pkg $$name failed"; exit 1; }; \
	done; echo "fuzz: $$n targets ran"
