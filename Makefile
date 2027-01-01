CC ?= cc
PYTHON ?= python3
# The tests shorten long waits. Slow computers need more time for a handshake.
TEST_HANDSHAKE_MS ?= 300
PS5_SDK ?= /opt/ps5-payload-sdk
LLVM_CONFIG ?= $(firstword $(wildcard /opt/homebrew/opt/llvm@19/bin/llvm-config /opt/homebrew/Cellar/llvm@19/*/bin/llvm-config /opt/homebrew/opt/llvm/bin/llvm-config) $(shell command -v llvm-config 2>/dev/null))
export LLVM_CONFIG
STUB_CC ?= $(if $(LLVM_CONFIG),$(shell $(LLVM_CONFIG) --bindir)/clang,clang)
STUB_LD ?= $(firstword $(wildcard $(if $(LLVM_CONFIG),$(shell $(LLVM_CONFIG) --bindir)/ld.lld)) $(shell command -v ld.lld 2>/dev/null))
PS5_CC = $(PS5_SDK)/bin/prospero-clang
CPPFLAGS += -Isrc -Ibuild -Ivendor/cjson -Ivendor/mbedtls/include -Ivendor/mbedtls -isystem vendor/kcp -DMBEDTLS_CONFIG_FILE='"mcd_mbedtls_config.h"' -DCJSON_NESTING_LIMIT=128
CFLAGS ?= -O2 -g
WARN = -std=c11 -Wall -Wextra -Wpedantic -pthread
HOST_STUB_BASE = 0x0828e800
# Game text is execute-only on the console: stub constants live in game data.
HOST_RODATA_BASE = 0x0af13d40
MBED_SOURCES = $(addprefix vendor/mbedtls/library/,sha1.c md5.c base64.c constant_time.c platform_util.c aes.c gcm.c cipher.c cipher_wrap.c md.c sha256.c ssl_tls.c ssl_msg.c ssl_ciphersuites.c ssl_client.c ssl_tls12_client.c ssl_tls12_server.c ssl_cookie.c \
  asn1parse.c asn1write.c bignum.c bignum_core.c bignum_mod.c bignum_mod_raw.c chacha20.c chachapoly.c ecdh.c ecdsa.c ecp.c ecp_curves.c ecp_curves_new.c oid.c pk.c pk_ecc.c pk_wrap.c pkcs5.c pkparse.c poly1305.c rsa.c rsa_alt_helpers.c sha512.c x509.c x509_crt.c)
SOURCES = src/main.c src/config.c src/util.c src/keys.c src/http.c src/websocket.c src/login.c src/characters.c src/peer.c src/party.c src/patcher.c src/host_patch.c src/secure.c src/os_random.c src/abuse.c src/stun.c src/portmap.c src/tracker.c src/match.c src/tunnel.c src/launch.c src/update.c vendor/kcp/ikcp.c src/game_bridge.c vendor/cjson/cJSON.c $(MBED_SOURCES)
HOST_OBJECTS = $(patsubst %.c,build/host/%.o,$(SOURCES))
PS5_OBJECTS = $(patsubst %.c,build/ps5/%.o,$(SOURCES) src/ps5_fs.c)
PS5_FS_WRAP = -Wl,--wrap=openat,--wrap=mkdirat,--wrap=unlinkat,--wrap=renameat,--wrap=fstatat,--wrap=dup
UNIT_SUPPORT = src/util.c src/os_random.c vendor/cjson/cJSON.c vendor/mbedtls/library/constant_time.c vendor/mbedtls/library/platform_util.c
UNIT_FLAGS = $(CPPFLAGS) $(CFLAGS) $(WARN) -D_DEFAULT_SOURCE
UNIT_HEADERS = $(wildcard src/*.h) vendor/cjson/cJSON.h vendor/mbedtls/mcd_mbedtls_config.h

build/host/vendor/kcp/ikcp.o build/ps5/vendor/kcp/ikcp.o: override CFLAGS += -w

.PHONY: all host ps5 check transport-check update-check unit-check secure-check secure-rng-check os-random-check abuse-check stun-check portmap-check tunnel-check game-bridge-check game-bridge-abuse-check host-patch-check release clean
all: host
host: build/mcd2-server-host
ps5: build/mcd2-server.elf
build/mcd2-server-host: $(HOST_OBJECTS)
	$(CC) $(CFLAGS) $(WARN) $^ -lm -o $@
build/mcd2-server.elf: $(PS5_OBJECTS)
	$(PS5_CC) $(CFLAGS) $(WARN) $^ $(PS5_FS_WRAP) -lSceUserService -lSceSystemService -o $@
# Native filesystem ABI regression payload; execution is an explicit console operation.
build/ps5-fs-test.elf: test/ps5_fs_test.c src/ps5_fs.c
	@mkdir -p $(@D)
	$(PS5_CC) $(CPPFLAGS) $(CFLAGS) $(WARN) -D__PROSPERO__ $^ $(PS5_FS_WRAP) -o $@
build/host/%.o: %.c
	@mkdir -p $(@D)
	$(CC) $(CPPFLAGS) $(CFLAGS) $(WARN) -D_DEFAULT_SOURCE -MMD -MP -c $< -o $@
# Adapt only the SDK math predicates consumed by this unchanged vendor object.
build/ps5/vendor/cjson/cJSON.o: vendor/cjson/cJSON.c vendor/cjson/cJSON.h src/ps5_math.h Makefile
	@mkdir -p $(@D)
	$(PS5_CC) $(CPPFLAGS) $(CFLAGS) $(WARN) -D__PROSPERO__ -include src/ps5_math.h -MMD -MP -c $< -o $@
build/ps5/%.o: %.c
	@mkdir -p $(@D)
	$(PS5_CC) $(CPPFLAGS) $(CFLAGS) $(WARN) -D__PROSPERO__ -MMD -MP -c $< -o $@
# Game-side stubs are a raw private blob, never objects in the payload link.
build/host_stubs.o: src/host_stubs.S
	@mkdir -p $(@D)
	$(STUB_CC) -target x86_64-unknown-freebsd -c $< -o $@
build/host_admission.o: src/host_patch.c src/host_patch.h
	@mkdir -p $(@D)
	$(STUB_CC) -target x86_64-unknown-freebsd -std=c11 -Oz -ffreestanding -fno-builtin -fno-stack-protector -fno-unwind-tables -fno-asynchronous-unwind-tables -fno-jump-tables -DMCD_HOST_GAME_GLUE -c $< -o $@
build/host_stubs.ld: Makefile
	@mkdir -p $(@D)
	@printf 'SECTIONS { . = %s; .text : { *(.text*) } . = %s; .rodata : { *(.rodata*) } /DISCARD/ : { *(.eh_frame*) *(.comment*) *(.note*) } }\n' '$(HOST_STUB_BASE)' '$(HOST_RODATA_BASE)' > $@
build/host_stubs.elf: build/host_stubs.o build/host_admission.o build/host_stubs.ld Makefile
	@test -n "$(STUB_LD)" || { echo "Set STUB_LD to an installed LLVM ld.lld" >&2; exit 1; }
	$(STUB_LD) -T build/host_stubs.ld -e mcd_host_stubs $(filter %.o,$^) -o $@
build/host_stubs_data.h: build/host_stubs.elf tools/embed_stubs.py
	$(PYTHON) tools/embed_stubs.py $< $@
build/host/src/host_patch.o build/ps5/src/host_patch.o: build/host_stubs_data.h
build/host-patch-test: test/host_patch_test.c src/host_patch.c src/host_patch.h build/host_stubs_data.h
	$(CC) $(CPPFLAGS) $(CFLAGS) $(WARN) test/host_patch_test.c src/host_patch.c -o $@
host-patch-check: build/host-patch-test build/host_stubs.elf
	./build/host-patch-test $(RAW_IMAGE)
	$(PYTHON) test/stub_text_reads.py build/host_stubs.elf
	$(PYTHON) test/quest_sync_emulation.py build/host_stubs.elf
	$(if $(RAW_IMAGE),$(PYTHON) test/guest_login_emulation.py build/host_stubs.elf $(RAW_IMAGE))
build/characters-test: test/characters_test.c src/characters.c src/peer.c $(UNIT_SUPPORT) $(UNIT_HEADERS)
	@mkdir -p $(@D)
	$(CC) $(UNIT_FLAGS) -DMCD_CHARACTERS_TESTING $(filter %.c,$^) -lm -o $@
build/party-test: test/party_test.c src/party.c $(UNIT_SUPPORT) $(UNIT_HEADERS)
	@mkdir -p $(@D)
	$(CC) $(UNIT_FLAGS) test/party_test.c $(UNIT_SUPPORT) -lm -o $@
build/login-test: test/login_test.c src/login.c vendor/cjson/cJSON.c $(UNIT_HEADERS)
	@mkdir -p $(@D)
	$(CC) $(UNIT_FLAGS) $(filter %.c,$^) -lm -o $@
build/heartbeat-websocket.o: src/websocket.c src/transport.h src/mcd.h
	@mkdir -p $(@D)
	$(CC) $(UNIT_FLAGS) -DMCD_WS_PING_MS=100 -DMCD_WS_PONG_MS=300 -c $< -o $@
build/transport-http.o: src/http.c src/launch.h src/transport.h src/secure.h src/abuse.h src/mcd.h
	@mkdir -p $(@D)
	$(CC) $(UNIT_FLAGS) -DMCD_TLS_HANDSHAKE_MS=$(TEST_HANDSHAKE_MS) -c $< -o $@
build/transport-tracker.o: src/tracker.c src/tracker.h src/transport.h src/secure.h src/portmap.h src/mcd.h
	@mkdir -p $(@D)
	$(CC) $(UNIT_FLAGS) -DMCD_TRACKER_TEST -DMCD_TRACKER_PING_MS=200 -DSTATUS_MS=300 -c $< -o $@
build/transport-tunnel.o: src/tunnel.c src/tunnel.h src/stun.h src/transport.h src/mcd.h
	@mkdir -p $(@D)
	$(CC) $(UNIT_FLAGS) -DMCD_TRACKER_TEST -DSILENT_MS=1000 -DKEEP_MS=300 -c $< -o $@
build/transport-party.o: src/party.c src/tracker.h src/game_bridge.h src/mcd.h
	@mkdir -p $(@D)
	$(CC) $(UNIT_FLAGS) -DGRACE_MS=4000 -DOWN_GAME_MS=8000 -c $< -o $@
build/transport-update.o: src/update.c src/update.h src/update_key.h src/launch.h src/tracker.h src/transport.h src/mcd.h
	@mkdir -p $(@D)
	$(CC) $(UNIT_FLAGS) -DMCD_UPDATE_TEST -DQUIET_MS=1500 -DAGAIN_MS=700 -DLATER_MS=60000 -c $< -o $@
build/transport-abuse.o: src/abuse.c src/abuse.h
	@mkdir -p $(@D)
	$(CC) $(UNIT_FLAGS) -DMCD_ABUSE_WINDOW_MS=5000 -DMCD_ABUSE_COOLDOWN_MS=600 -c $< -o $@
build/mcd2-server-transport-test: $(filter-out build/host/src/websocket.o build/host/src/http.o build/host/src/abuse.o build/host/src/tracker.o build/host/src/party.o build/host/src/tunnel.o build/host/src/update.o,$(HOST_OBJECTS)) build/transport-update.o build/transport-tracker.o build/transport-tunnel.o build/transport-party.o build/heartbeat-websocket.o build/transport-http.o build/transport-abuse.o
	$(CC) $(CFLAGS) $(WARN) $^ -lm -o $@
build/pagewalk-test: test/pagewalk_test.c src/pagewalk.h
	@mkdir -p $(@D)
	$(CC) $(UNIT_FLAGS) $< -o $@
build/keys-test: test/keys_test.c src/keys.c src/util.c src/os_random.c vendor/cjson/cJSON.c $(MBED_SOURCES) $(UNIT_HEADERS)
	@mkdir -p $(@D)
	$(CC) $(UNIT_FLAGS) $(filter %.c,$^) -lm -o $@
build/launch-test: test/launch_test.c src/launch.c $(UNIT_SUPPORT) $(UNIT_HEADERS)
	@mkdir -p $(@D)
	$(CC) $(UNIT_FLAGS) $(filter %.c,$^) -lm -o $@
build/pace-test: test/pace_test.c src/pace.h
	@mkdir -p $(@D)
	$(CC) $(UNIT_FLAGS) $< -o $@
unit-check: build/launch-test build/pace-test build/characters-test build/party-test build/login-test build/pagewalk-test build/keys-test
	./build/launch-test
	./build/pace-test
	./build/keys-test
	./build/pagewalk-test
	./build/characters-test
	./build/party-test
	./build/login-test
transport-check: build/mcd2-server-transport-test
	$(PYTHON) test/transport_test.py --server build/mcd2-server-transport-test --heartbeat-ms 100 --handshake-ms $(TEST_HANDSHAKE_MS) --abuse-cooldown-ms 600
update-check: build/mcd2-server-transport-test
	$(PYTHON) test/update_test.py --server build/mcd2-server-transport-test
SECURE_TEST_INPUTS = test/secure_test.c src/secure.c src/secure.h src/transport.h src/mcd.h src/os_random.c src/os_random.h src/tls_roots.h $(MBED_SOURCES) vendor/cjson/cJSON.h vendor/mbedtls/mcd_mbedtls_config.h
build/secure-test: $(SECURE_TEST_INPUTS)
	@mkdir -p $(@D)
	$(CC) $(UNIT_FLAGS) $(filter %.c,$^) -o $@
secure-check: build/secure-test
	./build/secure-test
build/secure-rng-test: $(SECURE_TEST_INPUTS) src/abuse.c src/abuse.h
	@mkdir -p $(@D)
	$(CC) $(UNIT_FLAGS) -DMCD_OS_RANDOM_TEST $(filter %.c,$^) -o $@
secure-rng-check: build/secure-rng-test
	./build/secure-rng-test
GAME_BRIDGE_TEST_INPUTS = test/game_bridge_test.c src/game_bridge.c src/game_bridge.h src/pace.h src/secure.c src/secure.h src/transport.h src/mcd.h src/host_patch.h src/os_random.c src/os_random.h src/abuse.c src/abuse.h src/util.c vendor/cjson/cJSON.c vendor/cjson/cJSON.h $(MBED_SOURCES)
build/game-bridge-test: $(GAME_BRIDGE_TEST_INPUTS)
	@mkdir -p $(@D)
	$(CC) $(UNIT_FLAGS) $(filter %.c,$^) -lm -o $@
build/tunnel-test: test/tunnel_test.c src/tunnel.c src/tunnel.h src/stun.c src/util.c build/host/vendor/kcp/ikcp.o
	@mkdir -p $(@D)
	$(CC) $(UNIT_FLAGS) -D_DARWIN_C_SOURCE test/tunnel_test.c src/stun.c $(UNIT_SUPPORT) $(addprefix vendor/mbedtls/library/,md.c md5.c sha1.c sha256.c sha512.c) build/host/vendor/kcp/ikcp.o -lm -o $@
tunnel-check: build/tunnel-test
	./build/tunnel-test
game-bridge-check: build/game-bridge-test
	./build/game-bridge-test stale-before-join
	./build/game-bridge-test wrong-source-flood
	./build/game-bridge-test revoke-handshake
	./build/game-bridge-test stop-handshake
	./build/game-bridge-test reverse
	./build/game-bridge-test tunnel
	./build/game-bridge-test tunnel-led
	./build/game-bridge-test
build/game-bridge-abuse-test: $(GAME_BRIDGE_TEST_INPUTS)
	@mkdir -p $(@D)
	$(CC) $(UNIT_FLAGS) -DMCD_GAME_COOKIE_MS=80 -DMCD_GAME_HANDSHAKE_MS=400 -DMCD_ABUSE_WINDOW_MS=10000 -DMCD_ABUSE_COOLDOWN_MS=600 $(filter %.c,$^) -lm -o $@
game-bridge-abuse-check: build/game-bridge-abuse-test
	./build/game-bridge-abuse-test abuse-spoof
	./build/game-bridge-abuse-test abuse-ban
build/abuse-test: test/abuse_test.c src/abuse.c src/abuse.h
	@mkdir -p $(@D)
	$(CC) $(UNIT_FLAGS) $(filter %.c,$^) -o $@
abuse-check: build/abuse-test
	./build/abuse-test
build/stun-test: test/stun_test.c src/stun.c src/stun.h src/os_random.c src/os_random.h
	@mkdir -p $(@D)
	$(CC) $(UNIT_FLAGS) -fsanitize=address,undefined -fno-sanitize-recover=all $(filter %.c,$^) -o $@
stun-check: build/stun-test
	./build/stun-test
build/portmap-test: test/portmap_test.c src/portmap.c src/portmap.h src/transport.h src/mcd.h
	@mkdir -p $(@D)
	$(CC) $(UNIT_FLAGS) -DMCD_PORTMAP_PORT=test_port -DMCD_PORTMAP_TEST $(filter %.c,$^) -o $@
portmap-check: build/portmap-test
	./build/portmap-test
build/os-random-test: test/os_random_test.c src/os_random.c src/os_random.h
	@mkdir -p $(@D)
	$(CC) $(UNIT_FLAGS) -DMCD_OS_RANDOM_TEST $(filter %.c,$^) -o $@
os-random-check: build/os-random-test
	./build/os-random-test
check: unit-check transport-check update-check secure-check secure-rng-check os-random-check abuse-check stun-check portmap-check game-bridge-check game-bridge-abuse-check
# What players get: no debug data, no paths of this machine.
release:
	@rm -rf build/ps5
	$(MAKE) ps5 CFLAGS="-O2 -ffile-prefix-map=$(CURDIR)=."
	@mkdir -p dist
	$(PS5_SDK)/bin/prospero-strip --strip-all -o dist/mcd2-server.elf build/mcd2-server.elf
	@rm -rf build/ps5 build/mcd2-server.elf
	cd dist && shasum -a 256 mcd2-server.elf
clean:
	rm -rf build dist
-include $(HOST_OBJECTS:.o=.d) $(PS5_OBJECTS:.o=.d)
