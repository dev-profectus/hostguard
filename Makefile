# make            build/hostguard
# make check      run the tests; as root they also cover the ownership rules
# SANITIZE=1      AddressSanitizer and UndefinedBehaviorSanitizer
# RUN="valgrind"  run the tests under another program

CC ?= cc
BUILD ?= build
SANITIZE ?= 0
RUN ?=

CPPFLAGS_ALL = -D_XOPEN_SOURCE=700 -Isrc $(CPPFLAGS)
WARNINGS = -Wall -Wextra -Werror -Wpedantic -Wshadow -Wconversion -Wformat=2 \
	-Wstrict-prototypes -Wmissing-prototypes -Wvla -Wundef -Wcast-qual -Wwrite-strings
CFLAGS_ALL = -std=c11 $(WARNINGS) -g -fPIE -fstack-protector-strong
LDFLAGS_ALL = -pie -Wl,-z,relro,-z,now,-z,noexecstack $(LDFLAGS)

# The fortified functions hide errors from the sanitizers, so it is one or the other.
ifeq ($(SANITIZE),1)
CFLAGS_ALL += -O1 -U_FORTIFY_SOURCE -fsanitize=address,undefined -fno-sanitize-recover=all \
	-fno-omit-frame-pointer
else
CFLAGS_ALL += -O2 -U_FORTIFY_SOURCE -D_FORTIFY_SOURCE=2
endif
CFLAGS_ALL += $(CFLAGS)

HEADERS = $(wildcard src/*.h) tests/test.h
OBJECTS = $(patsubst src/%.c,$(BUILD)/%.o,$(wildcard src/*.c))
TEST_OBJECTS = $(patsubst tests/%.c,$(BUILD)/tests/%.o,$(wildcard tests/*.c)) \
	$(filter-out $(BUILD)/main.o,$(OBJECTS))

.PHONY: all check clean

all: $(BUILD)/hostguard

$(BUILD)/hostguard: $(OBJECTS)
	$(CC) $(CFLAGS_ALL) $(OBJECTS) $(LDFLAGS_ALL) -o $@

$(BUILD)/run-tests: $(TEST_OBJECTS)
	$(CC) $(CFLAGS_ALL) $(TEST_OBJECTS) $(LDFLAGS_ALL) -o $@

$(BUILD)/%.o: src/%.c $(HEADERS) Makefile
	@mkdir -p $(@D)
	$(CC) $(CPPFLAGS_ALL) $(CFLAGS_ALL) -c $< -o $@

$(BUILD)/tests/%.o: tests/%.c $(HEADERS) Makefile
	@mkdir -p $(@D)
	$(CC) $(CPPFLAGS_ALL) $(CFLAGS_ALL) -c $< -o $@

# In a copy: Git does not keep owners, modes, links or FIFOs, so the tests set them there.
check: $(BUILD)/hostguard $(BUILD)/run-tests
	@set -e; umask 022; work=$$(mktemp -d); trap 'rm -rf "$$work"' EXIT; \
	cp -R tests/fixtures tests/golden "$$work"; cd "$$work"; \
	ASAN_OPTIONS=exitcode=99 UBSAN_OPTIONS=exitcode=99:print_stacktrace=1 \
	$(RUN) $(abspath $(BUILD))/run-tests $(abspath $(BUILD))/hostguard

clean:
	rm -rf $(BUILD)
