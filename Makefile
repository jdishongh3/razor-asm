AS      := as
LD      := ld
STRIP   := strip
ASFLAGS := --64
LDFLAGS := -static -nostdlib --gc-sections --build-id=none -z noexecstack

SRCS := \
	src/sys.s \
	src/simd_scan.s \
	src/elf_audit.s \
	src/tracer.s \
	src/chaos.s \
	src/main.s

OBJS := $(patsubst src/%.s,build/%.o,$(SRCS))

.PHONY: all clean test chaos bench cpuid audit-self verify-elf

all: razor

build:
	mkdir -p build

build/%.o: src/%.s | build
	$(AS) $(ASFLAGS) -o $@ $<

razor: $(OBJS)
	$(LD) $(LDFLAGS) -o $@ $(OBJS)
	$(STRIP) --strip-all $@
	@ls -lh $@

test: razor
	./razor selftest
	./razor help >/dev/null
	@./razor __unknown_cmd__ >/dev/null 2>&1; test $$? -eq 2 && echo "PASS: Fail-closed CLI exit code 2 on unknown command"

chaos: razor
	./razor chaos

bench: razor
	./razor bench

cpuid: razor
	./razor cpuid

audit-self: razor
	./razor audit ./razor

verify-elf: razor
	@echo "==> Auditing static x86-64 ELF posture (0 libc, NX stack, 0 RWX)..."
	@readelf -d razor | grep -q "There is no dynamic section" && echo "PASS: Zero dynamic dependencies (0 libc)"
	@readelf -lW razor | grep "GNU_STACK" | grep -qv "RWE" && echo "PASS: Non-executable stack (NX)"
	@! readelf -lW razor | grep -q "RWE" && echo "PASS: Zero RWX ELF program headers"
	@./razor audit ./razor

clean:
	rm -rf build razor
