# minios — RISC-V 64 Freestanding C++20 Kernel Makefile

# Toolchain (Homebrew LLVM on macOS; can still be overridden via `make CXX=...`)
LLVM_BIN := /opt/homebrew/opt/llvm/bin
CXX      := $(LLVM_BIN)/clang++
OBJCOPY  := $(LLVM_BIN)/llvm-objcopy
OBJDUMP  := $(LLVM_BIN)/llvm-objdump
READELF  := $(LLVM_BIN)/llvm-readelf
FORMAT   := $(LLVM_BIN)/clang-format
LD       := /opt/homebrew/bin/ld.lld
QEMU     := qemu-system-riscv64

# Runtime configuration
SMP      ?= 1
MEM      ?= 128M
GDB_PORT ?= 1234

# Directories & outputs
BUILD_DIR := build
KERNEL_ELF := $(BUILD_DIR)/kernel.elf
KERNEL_BIN := $(BUILD_DIR)/kernel.bin
KERNEL_ASM := $(BUILD_DIR)/kernel.asm
LINKER_SCRIPT := kernel/arch/riscv64/kernel.ld

# Include paths
INCLUDES := \
	-Ikernel/arch/riscv64/include \
	-Ikernel/drivers/include \
	-Ikernel/lib/include \
	-Ikernel/mm/include \
	-Ikernel/sync/include \
	-Ikernel/sched/include \
	-Ikernel/proc/include \
	-Ikernel/fs/include \
	-Ikernel/net/include \
	-Ikernel/io/include \
	-Ikernel/bpf/include \
	-Ikernel/shell/include

INTERACTIVE ?= 0
ifeq ($(INTERACTIVE),1)
EXTRA_DEFS := -DMINIOS_INTERACTIVE_SHELL=1
else
EXTRA_DEFS :=
endif

# Common target flags (RV64GC, LP64D ABI, medany code model for high/physical addresses)
TARGET_FLAGS := \
	--target=riscv64-unknown-none-elf \
	-march=rv64gc \
	-mabi=lp64d \
	-mcmodel=medany

# Freestanding C++20 flags
CXXFLAGS := \
	$(TARGET_FLAGS) \
	$(INCLUDES) \
	$(EXTRA_DEFS) \
	-std=c++20 \
	-ffreestanding \
	-nostdlib \
	-nostdinc++ \
	-fno-exceptions \
	-fno-rtti \
	-fno-threadsafe-statics \
	-fno-use-cxa-atexit \
	-fno-pie \
	-fno-stack-protector \
	-fno-omit-frame-pointer \
	-Wall -Wextra -Werror=return-type -Wframe-larger-than=2048 \
	-g -O2 \
	-MMD -MP

ASFLAGS := \
	$(TARGET_FLAGS) \
	$(INCLUDES) \
	-g

LDFLAGS := \
	-T $(LINKER_SCRIPT) \
	--gc-sections \
	-Map=$(BUILD_DIR)/kernel.map

# Source files (ordered explicitly for clarity as phases grow)
ASM_SRCS := \
	kernel/arch/riscv64/boot/entry.S \
	kernel/arch/riscv64/trap/trap_entry.S \
	kernel/sched/switch.S \
	kernel/proc/user_embed.S

CXX_SRCS := \
	kernel/arch/riscv64/sbi.cpp \
	kernel/arch/riscv64/smp.cpp \
	kernel/arch/riscv64/trap/trap.cpp \
	kernel/arch/riscv64/trap/timer.cpp \
	kernel/drivers/uart.cpp \
	kernel/drivers/plic.cpp \
	kernel/drivers/virtio_blk.cpp \
	kernel/drivers/virtio_net.cpp \
	kernel/lib/string.cpp \
	kernel/lib/kprintf.cpp \
	kernel/lib/panic.cpp \
	kernel/mm/dtb.cpp \
	kernel/mm/buddy.cpp \
	kernel/mm/sv39.cpp \
	kernel/mm/slub.cpp \
	kernel/mm/vmscan.cpp \
	kernel/mm/kasan.cpp \
	kernel/mm/vma.cpp \
	kernel/mm/mm.cpp \
	kernel/sync/rcu.cpp \
	kernel/sync/pi_mutex.cpp \
	kernel/sched/sched.cpp \
	kernel/proc/elf.cpp \
	kernel/proc/container.cpp \
	kernel/proc/syscall.cpp \
	kernel/fs/page_cache.cpp \
	kernel/fs/journal.cpp \
	kernel/fs/vfs.cpp \
	kernel/fs/tmpfs.cpp \
	kernel/fs/procfs.cpp \
	kernel/fs/minifs.cpp \
	kernel/fs/overlayfs.cpp \
	kernel/fs/cowfs.cpp \
	kernel/fs/pipe.cpp \
	kernel/fs/epoll.cpp \
	kernel/net/net.cpp \
	kernel/net/tcp_socket.cpp \
	kernel/net/dns_http.cpp \
	kernel/io/io_uring.cpp \
	kernel/bpf/minibpf.cpp \
	kernel/shell/shell.cpp \
	kernel/init/kmain.cpp

USER_PHASE5_ELF := $(BUILD_DIR)/user_phase5.elf
USER_USH_ELF    := $(BUILD_DIR)/user_ush.elf
USER_HELLO_ELF  := $(BUILD_DIR)/user_hello.elf
USER_CRASH_ELF  := $(BUILD_DIR)/user_crash.elf
USER_ELFS       := $(USER_PHASE5_ELF) $(USER_USH_ELF) $(USER_HELLO_ELF) $(USER_CRASH_ELF)

USER_CXXFLAGS := $(TARGET_FLAGS) -Iuser -std=c++20 -ffreestanding -nostdlib -nostdinc++ \
	-fno-builtin -fno-exceptions -fno-rtti -fno-pie -fno-stack-protector -Wall -Wextra -O2

OBJS := \
	$(patsubst %.S,$(BUILD_DIR)/%.o,$(ASM_SRCS)) \
	$(patsubst %.cpp,$(BUILD_DIR)/%.o,$(CXX_SRCS))

DEPS := $(OBJS:.o=.d)

# QEMU command
QEMU_FLAGS := \
	-machine virt \
	-bios default \
	-nographic \
	-smp $(SMP) \
	-m $(MEM) \
	-kernel $(KERNEL_ELF)

.PHONY: all build run shell utm pdf book debug dump readelf test test-all test-p0 test-p1 test-p2 test-p3 test-p4 test-p5 test-p6 test-p7 test-p8 test-p9 clean help

all: build

build: $(KERNEL_ELF) $(KERNEL_BIN)

$(USER_PHASE5_ELF): user/phase5_test.cpp user/syscall_user.hpp user/user.ld
	@mkdir -p $(dir $@)
	$(CXX) $(USER_CXXFLAGS) -c $< -o $(BUILD_DIR)/user_phase5.o
	$(LD) -T user/user.ld -o $@ $(BUILD_DIR)/user_phase5.o
	@echo "[USR] Built $@"

$(USER_USH_ELF): user/ush.cpp user/syscall_user.hpp user/user.ld
	@mkdir -p $(dir $@)
	$(CXX) $(USER_CXXFLAGS) -c $< -o $(BUILD_DIR)/user_ush.o
	$(LD) -T user/user.ld -o $@ $(BUILD_DIR)/user_ush.o
	@echo "[USR] Built $@"

$(USER_HELLO_ELF): user/hello.cpp user/syscall_user.hpp user/user.ld
	@mkdir -p $(dir $@)
	$(CXX) $(USER_CXXFLAGS) -c $< -o $(BUILD_DIR)/user_hello.o
	$(LD) -T user/user.ld -o $@ $(BUILD_DIR)/user_hello.o
	@echo "[USR] Built $@"

$(USER_CRASH_ELF): user/crash.cpp user/syscall_user.hpp user/user.ld
	@mkdir -p $(dir $@)
	$(CXX) $(USER_CXXFLAGS) -c $< -o $(BUILD_DIR)/user_crash.o
	$(LD) -T user/user.ld -o $@ $(BUILD_DIR)/user_crash.o
	@echo "[USR] Built $@"

$(BUILD_DIR)/kernel/proc/user_embed.o: kernel/proc/user_embed.S $(USER_ELFS)
	@mkdir -p $(dir $@)
	$(CXX) $(ASFLAGS) -c $< -o $@

$(KERNEL_ELF): $(OBJS) $(LINKER_SCRIPT)
	@mkdir -p $(dir $@)
	$(LD) $(LDFLAGS) -o $@ $(OBJS)
	@echo "[LD]  Built $@"

$(KERNEL_BIN): $(KERNEL_ELF)
	$(OBJCOPY) -O binary $< $@
	@echo "[BIN] Built $@"

$(BUILD_DIR)/%.o: %.S
	@mkdir -p $(dir $@)
	$(CXX) $(ASFLAGS) -c $< -o $@

$(BUILD_DIR)/%.o: %.cpp
	@mkdir -p $(dir $@)
	$(CXX) $(CXXFLAGS) -c $< -o $@

run: build
	$(QEMU) $(QEMU_FLAGS)

# Interactive full-system boot with 4 CPUs, VirtIO-Blk disk, VirtIO-Net SLIRP, and live Shell!
shell:
	@mkdir -p $(BUILD_DIR)
	@test -f $(BUILD_DIR)/disk.img || dd if=/dev/zero of=$(BUILD_DIR)/disk.img bs=1M count=4 status=none
	$(MAKE) clean
	$(MAKE) build INTERACTIVE=1
	$(QEMU) -machine virt -bios default -nographic -smp 4 -m 128M \
		-drive file=$(BUILD_DIR)/disk.img,if=none,format=raw,id=hd0 \
		-device virtio-blk-device,drive=hd0 \
		-netdev user,id=net0 \
		-device virtio-net-device,netdev=net0 \
		-kernel $(KERNEL_ELF)

# Build interactive kernel and package a ready-to-import UTM VM bundle (build/minios.utm)
utm:
	$(MAKE) clean
	$(MAKE) build INTERACTIVE=1
	@bash scripts/make_utm.sh build/minios.utm

debug: build
	@echo "[DEBUG] QEMU waiting on tcp::$(GDB_PORT) (connect with gdb/lldb)..."
	$(QEMU) $(QEMU_FLAGS) -gdb tcp::$(GDB_PORT) -S

dump: $(KERNEL_ELF)
	$(OBJDUMP) -d -S -C $(KERNEL_ELF) > $(KERNEL_ASM)
	@echo "[DUMP] Wrote disassembly to $(KERNEL_ASM)"

readelf: $(KERNEL_ELF)
	$(READELF) -S -l $(KERNEL_ELF)

test-p0: build
	@bash scripts/test_phase0.sh

test-p1: build
	@bash scripts/test_phase1.sh

test-p2: build
	@bash scripts/test_phase2.sh

test-p3: build
	@bash scripts/test_phase3.sh

test-p4: build
	@bash scripts/test_phase4.sh

test-p5: build
	@bash scripts/test_phase5.sh

test-p6: build
	@bash scripts/test_phase6.sh

test-p7: build
	@bash scripts/test_phase7.sh

test-p8: build
	@bash scripts/test_phase8.sh

test-p9: build
	@bash scripts/test_phase9.sh

test-all: build
	@bash scripts/test_phase0.sh
	@bash scripts/test_phase1.sh
	@bash scripts/test_phase2.sh
	@bash scripts/test_phase3.sh
	@bash scripts/test_phase4.sh
	@bash scripts/test_phase5.sh
	@bash scripts/test_phase6.sh
	@bash scripts/test_phase7.sh
	@bash scripts/test_phase8.sh
	@bash scripts/test_phase9.sh
	@echo ""
	@echo "============================================================"
	@echo "[ALL PASS] minios Phases 0 .. 9 full test suite PASSED!"
	@echo "============================================================"

test: test-p9

compdb:
	@python3 scripts/gen_compdb.py "$(CURDIR)" "$(CXX)" "$(CXXFLAGS)" $(CXX_SRCS)

format:
	@find kernel user -type f \( -name '*.cpp' -o -name '*.hpp' \) -exec $(FORMAT) -i {} +
	@echo "[FMT] Formatted all C++ sources with LLVM default clang-format"

pdf:
	@python3 scripts/export_pdf.py

book:
	@cd docs/book && \
		/Library/TeX/texbin/xelatex -interaction=nonstopmode -halt-on-error main.tex >/dev/null && \
		/Library/TeX/texbin/xelatex -interaction=nonstopmode -halt-on-error main.tex >/dev/null && \
		cp main.pdf ../minios-book.pdf && \
		rm -f main.aux main.log main.out main.toc main.pdf
	@echo "[BOOK] Built docs/minios-book.pdf (XeLaTeX + TikZ)"

clean:
	rm -rf $(BUILD_DIR)

help:
	@echo "minios build targets:"
	@echo "  make build    - Compile kernel.elf, kernel.bin, and user ELF64 binary"
	@echo "  make shell    - Boot full 4-core OS with Disk + Network + interactive Shell"
	@echo "  make test-all - Run ALL automated QEMU tests (Phase 0 through Phase 9)"
	@echo "  make test-pN  - Run Phase N automated QEMU test (N = 0..9)"
	@echo "  make run      - Quick QEMU run (SMP=$(SMP), MEM=$(MEM))"
	@echo "  make dump     - Disassemble kernel.elf to $(KERNEL_ASM)"
	@echo "  make readelf  - Inspect ELF section & program headers"
	@echo "  make debug    - Start QEMU paused for GDB/LLDB on port $(GDB_PORT)"
	@echo "  make utm      - Build interactive kernel & generate UTM VM bundle"
	@echo "  make compdb   - Generate compile_commands.json for VSCode/clangd"
	@echo "  make format   - Format all C++ files with LLVM default clang-format"
	@echo "  make clean    - Remove build artifacts"

-include $(DEPS)
