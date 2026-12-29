# libglitchcore build - single entry point.
#
# Host targets orchestrate Docker; the actual cross-compilation runs inside
# the container via this same Makefile (distinct target names - see the two
# sections below).
#
# Host targets (run these):
#   make build                     full composition (xray+mihomo), all platforms
#   make build ENGINES=xray         any engine subset (comma/space separated)
#   make build TUN_LAYER=tun2socks  the variant on the tun2socks bridge (default: singtun)
#   make test                      unit + integration smoke tests (in the container)
#   make wintun-symbols            symbol check of the Windows binary (in the container)
#   make image                     (re)build the Docker toolchain image only
#   make notices                   rewrite THIRD_PARTY_GO_MODULES.txt (needs Go and the module cache)
#   make notices-check             fail when the committed file differs from a fresh run
#   make clean                     remove build_output
#   make help                      list targets
#
# Container-only targets (invoked as `docker run <image> <target>`, not by hand):
#   ffi, run-tests, run-wintun-symbols
#
# Recipes are POSIX sh: dash-safe inside the Ubuntu build image, and the host's
# GNU Make uses Git's sh on Windows. Paths differ by side: host targets mount
# $(CURDIR); container targets use the fixed /app mount point.

IMAGE_NAME     := libglitchcore_builder
IMAGE_TAG      := $(or $(shell sha256sum "$(CURDIR)/Dockerfile" 2>/dev/null | cut -c1-12),latest)
IMAGE          := $(IMAGE_NAME):$(IMAGE_TAG)
# A new version takes the SHA2-256 that https://www.wintun.net/ gives beside its
# download. ci.yml reads both lines.
WINTUN_VERSION := 0.14.1
WINTUN_SHA256  := 07c256185d6ee3652e09fa55c0b673e2624b565e02c4b9091c79ca7d2f24ef51

# The release build's tag sets and Android ABIs. `ffi` builds with them and
# `make notices` lists the licences of what they link.
BASE_TAGS         := with_gvisor
SERVICE_TAGS      := service
ANDROID_TAGS      := cmfa
MIHOMO_TRIM_TAGS  := no_tailscale no_easytier no_zerotier
ANDROID_SPECS     := arm64:arm64-v8a:aarch64-linux-android21-clang arm:armeabi-v7a:armv7a-linux-androideabi21-clang amd64:x86_64:x86_64-linux-android21-clang
ANDROID_GOARCHS   := $(foreach spec,$(ANDROID_SPECS),$(firstword $(subst :, ,$(spec))))

# Engine composition (comma/space separated subset of: xray mihomo).
ENGINES ?= xray,mihomo

# TUN layer variant: singtun (the main one) or tun2socks (build tag with_tun2socks).
TUN_LAYER ?= singtun

# The release tag stamped into the library; the release workflow passes it.
CORE_VERSION ?= $(or $(shell git describe --tags --always 2>/dev/null),unknown)

# One shell per recipe, abort on first failure.
.ONESHELL:
.SHELLFLAGS := -ec

.PHONY: build test wintun-symbols image clean help ffi run-tests run-wintun-symbols notices notices-check

# ---------------------------------------------------------------------------
# Host targets - Docker orchestration
# ---------------------------------------------------------------------------

help:
	@echo "libglitchcore build:"
	@echo "  make build                     full native libs (all platforms, via Docker)"
	@echo "  make build ENGINES=xray         any engine subset"
	@echo "  make build TUN_LAYER=tun2socks  the tun2socks-bridge variant"
	@echo "  make test                      unit + smoke tests (via Docker)"
	@echo "  make wintun-symbols            symbol check of the Windows binary (via Docker)"
	@echo "  make image                     rebuild the Docker toolchain image"
	@echo "  make notices                   rewrite THIRD_PARTY_GO_MODULES.txt"
	@echo "  make notices-check             fail when it is out of date"
	@echo "  make clean                     remove build_output"

# Build only when an image matching the current Dockerfile tag is absent (CI
# pulls it from GHCR first; local dev reuses it until the Dockerfile changes).
image:
	@if [ -z "$(FORCE_IMAGE)" ] && docker image inspect $(IMAGE) >/dev/null 2>&1; then
	  echo "[image] $(IMAGE) present; FORCE_IMAGE=1 to rebuild"
	else
	  docker build -t $(IMAGE) -f "$(CURDIR)/Dockerfile" "$(CURDIR)"
	fi

build: image
	mkdir -p "$(CURDIR)/build_output"
	docker run --rm \
	  -v "$(CURDIR):/app" \
	  -v "$(CURDIR)/build_output:/app/build_output" \
	  -e GLITCH_ENGINES="$(ENGINES)" \
	  -e GLITCH_TUN_LAYER="$(TUN_LAYER)" \
	  -e GLITCH_CORE_VERSION="$(CORE_VERSION)" \
	  $(IMAGE) ffi

test: image
	docker run --rm \
	  -v "$(CURDIR):/app" \
	  -v "$(CURDIR)/build_output:/app/build_output" \
	  -e GLITCH_ENGINES="$(ENGINES)" \
	  -e GLITCH_TUN_LAYER="$(TUN_LAYER)" \
	  -e GLITCH_TEST_SHORT_SESSION_CHANGES \
	  $(IMAGE) run-tests

wintun-symbols: image
	docker run --rm -v "$(CURDIR):/app" $(IMAGE) run-wintun-symbols

clean:
	rm -rf "$(CURDIR)/build_output"/*

# ---------------------------------------------------------------------------
# Container targets - the actual cross-compile (need the toolchain image)
# ---------------------------------------------------------------------------

ffi:
	cd /app
	go mod tidy
	XRAY_VER=$$(go list -m -f '{{.Version}}' github.com/xtls/xray-core 2>/dev/null || echo unknown)
	MIHOMO_VER=$$(go list -m -f '{{.Version}}' github.com/metacubex/mihomo 2>/dev/null || echo unknown)
	CORE_VER=$${GLITCH_CORE_VERSION:-unknown}
	LDFLAGS="-s -w -X main.builtCoreVersion=$$CORE_VER -X main.builtXrayCoreVersion=$$XRAY_VER -X main.builtMihomoVersion=$$MIHOMO_VER"
	# -checklinkname=0: xray's finalmask (via pion) links wlynxg/anet, whose Android
	# file reaches net.zoneCache by go:linkname, which Go 1.27 refuses; xray's own
	# release builds pass the same flag.
	ANDROID_LDFLAGS="$$LDFLAGS -checklinkname=0 -extldflags \"-Wl,-z,max-page-size=16384 -Wl,-z,common-page-size=16384\""
	# Engine set -> negative build tags (default: everything in).
	ENGINE_SET=$$(printf '%s' "$${GLITCH_ENGINES:-xray,mihomo}" | tr ',' ' ')
	HAS_XRAY=""; HAS_MIHOMO=""
	for e in $$ENGINE_SET; do
	  case "$$e" in
	    xray) HAS_XRAY=1 ;;
	    mihomo) HAS_MIHOMO=1 ;;
	    *) echo "[ERR] unknown engine '$$e' (valid: xray mihomo)"; exit 1 ;;
	  esac
	done
	if [ -z "$$HAS_XRAY$$HAS_MIHOMO" ]; then echo "[ERR] empty engine set"; exit 1; fi
	NO_TAGS=""
	if [ -z "$$HAS_XRAY" ]; then NO_TAGS="$$NO_TAGS no_xray"; fi
	if [ -z "$$HAS_MIHOMO" ]; then NO_TAGS="$$NO_TAGS no_mihomo"; fi
	# mihomo outbounds no share link reaches; easytier alone embeds a ~7 MB WASM core.
	if [ -n "$$HAS_MIHOMO" ]; then NO_TAGS="$$NO_TAGS $(MIHOMO_TRIM_TAGS)"; fi
	case "$${GLITCH_TUN_LAYER:-singtun}" in
	  singtun) ;;
	  tun2socks) NO_TAGS="$$NO_TAGS with_tun2socks" ;;
	  *) echo "[ERR] unknown TUN layer $${GLITCH_TUN_LAYER} (valid: singtun tun2socks)"; exit 1 ;;
	esac
	# cmfa gates mihomo's Android package reader; only meaningful with mihomo in.
	CMFA=""
	if [ -n "$$HAS_MIHOMO" ]; then CMFA="$(ANDROID_TAGS)"; fi
	echo "[INFO] engines: $$ENGINE_SET (extra tags:$$NO_TAGS)"
	FFI=/app/build_output/ffi
	rm -rf /app/build_output/*
	# --- Android (arm64, armv7, amd64) ---
	for spec in $(ANDROID_SPECS); do
	  arch=$${spec%%:*}; rest=$${spec#*:}; jni=$${rest%%:*}; cc=$${rest##*:}
	  echo "[INFO] android/$$arch -> $$jni"
	  out="$$FFI/android/$$jni"; mkdir -p "$$out"
	  GOOS=android GOARCH=$$arch GOARM=7 CGO_ENABLED=1 \
	    CC="$$ANDROID_NDK_HOME/toolchains/llvm/prebuilt/linux-x86_64/bin/$$cc" \
	    CGO_CFLAGS="-I$$DART_SDK/include" CGO_LDFLAGS="-landroid -llog" \
	    go build -buildvcs=false -tags="$(BASE_TAGS) $$CMFA $$NO_TAGS" -buildmode=c-shared -ldflags="$$ANDROID_LDFLAGS" -o "$$out/libglitchcore.so" ./
	  if [ "$$arch" = "arm64" ] && [ -f "$$out/libglitchcore.h" ]; then cp "$$out/libglitchcore.h" "$$FFI/libglitchcore.h"; fi
	done
	echo "[OK] Android libraries built"
	# --- Linux ---
	out="$$FFI/linux"; mkdir -p "$$out"
	GOOS=linux GOARCH=amd64 CGO_ENABLED=1 CC=gcc \
	  go build -buildvcs=false -tags="$(BASE_TAGS) $$NO_TAGS" -buildmode=c-shared -ldflags="$$LDFLAGS" -o "$$out/libglitchcore.so" ./
	[ -f "$$FFI/libglitchcore.h" ] || cp "$$out/libglitchcore.h" "$$FFI/libglitchcore.h"
	echo "[OK] Linux library built"
	# --- Windows (c-shared DLL + service exe) ---
	out="$$FFI/windows"; mkdir -p "$$out"
	GOOS=windows GOARCH=amd64 CGO_ENABLED=1 CC=x86_64-w64-mingw32-gcc \
	  go build -buildvcs=false -tags="$(BASE_TAGS) $$NO_TAGS" -buildmode=c-shared -ldflags="$$LDFLAGS" -o "$$out/libglitchcore.dll" ./
	GOOS=windows GOARCH=amd64 CGO_ENABLED=1 CC=x86_64-w64-mingw32-gcc \
	  go build -buildvcs=false -tags="$(SERVICE_TAGS) $(BASE_TAGS) $$NO_TAGS" -ldflags="$$LDFLAGS" -o "$$out/glitch_vpn_core_service.exe" ./
	echo "[OK] Windows libraries built"
	# --- Wintun (its archive cached under /app/.cache) ---
	wt="/app/.cache/wintun-$(WINTUN_VERSION).zip"
	if ! echo "$(WINTUN_SHA256)  $$wt" | sha256sum -c --status 2>/dev/null; then
	  mkdir -p /app/.cache
	  wget -q -O "$$wt" "https://www.wintun.net/builds/wintun-$(WINTUN_VERSION).zip"
	  echo "$(WINTUN_SHA256)  $$wt" | sha256sum -c -
	fi
	unzip -o -q -j "$$wt" "*/bin/amd64/wintun.dll" "*/include/wintun.h" -d "$$FFI/windows"
	echo "[OK] All FFI libraries in $$FFI"

run-tests:
	cd /app
	ENGINE_SET=$$(printf '%s' "$${GLITCH_ENGINES:-xray,mihomo}" | tr ',' ' ')
	NO_TAGS=""
	case " $$ENGINE_SET " in *" xray "*) ;; *) NO_TAGS="$$NO_TAGS no_xray" ;; esac
	case " $$ENGINE_SET " in *" mihomo "*) NO_TAGS="$$NO_TAGS $(MIHOMO_TRIM_TAGS)" ;; *) NO_TAGS="$$NO_TAGS no_mihomo" ;; esac
	case "$${GLITCH_TUN_LAYER:-singtun}" in
	  singtun) ;;
	  tun2socks) NO_TAGS="$$NO_TAGS with_tun2socks" ;;
	  *) echo "[ERR] unknown TUN layer $${GLITCH_TUN_LAYER} (valid: singtun tun2socks)"; exit 1 ;;
	esac
	GOOS=linux GOARCH=amd64 CGO_ENABLED=1 CC=gcc CGO_CFLAGS="-I$$DART_SDK/include" \
	  go test -tags="with_gvisor $$NO_TAGS" -count=1 -timeout 10m ./...
	GOOS=linux GOARCH=amd64 CGO_ENABLED=0 \
	  go test -tags="integration with_gvisor $$NO_TAGS" -count=1 -timeout 10m ./internal/smoke/
	echo "[OK] Tests passed"

# The main variant's service binary, with the release's tags: no tun2socks
# symbol, and sing-tun's Wintun binding creates the adapter. Built unstripped,
# for `go tool nm` to read.
run-wintun-symbols:
	cd /app
	GOOS=windows GOARCH=amd64 CGO_ENABLED=1 CC=x86_64-w64-mingw32-gcc CGO_CFLAGS="-I$$DART_SDK/include" \
	  go build -buildvcs=false -tags="$(SERVICE_TAGS) $(BASE_TAGS) $(MIHOMO_TRIM_TAGS)" -o /tmp/core.exe ./
	go tool nm /tmp/core.exe > /tmp/symbols.txt
	tun2socks=$$(grep -c 'tun2socks' /tmp/symbols.txt || true)
	singtun=$$(grep -c 'sing-tun/internal/wintun\.CreateAdapter' /tmp/symbols.txt || true)
	echo "tun2socks symbols: $$tun2socks, sing-tun's CreateAdapter: $$singtun"
	[ "$$tun2socks" = "0" ] && [ "$$singtun" != "0" ]

# ---------------------------------------------------------------------------
# Licence notices - host Go toolchain, no Docker
# ---------------------------------------------------------------------------

NOTICES_FLAGS := -base-tags "$(BASE_TAGS) $(MIHOMO_TRIM_TAGS)" -android-tags "$(ANDROID_TAGS)" -service-tags "$(SERVICE_TAGS)" -android-archs "$(ANDROID_GOARCHS)"

# Every Go module the release binaries link, with its licence text.
notices:
	cd "$(CURDIR)"
	go mod download
	go run ./tools/gonotices $(NOTICES_FLAGS) -out THIRD_PARTY_GO_MODULES.txt

notices-check:
	cd "$(CURDIR)"
	go mod download
	go mod tidy -diff
	fresh=$$(mktemp)
	go run ./tools/gonotices $(NOTICES_FLAGS) -out "$$fresh"
	if ! cmp -s "$$fresh" THIRD_PARTY_GO_MODULES.txt; then
	  rm -f "$$fresh"
	  echo "[ERR] THIRD_PARTY_GO_MODULES.txt is out of date: run make notices"
	  exit 1
	fi
	rm -f "$$fresh"
	echo "[OK] THIRD_PARTY_GO_MODULES.txt is current"
