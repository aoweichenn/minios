# minios — RISC-V 64 Freestanding C++20 Kernel Makefile

# Toolchain (Homebrew LLVM on macOS; can still be overridden via `make CXX=...`)
LLVM_BIN := /opt/homebrew/opt/llvm/bin
CXX      := $(LLVM_BIN)/clang++
OBJCOPY  := $(LLVM_BIN)/llvm-objcopy
OBJDUMP  := $(LLVM_BIN)/llvm-objdump
READELF  := $(LLVM_BIN)/llvm-readelf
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
	-Ikernel/net/include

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
	kernel/mm/vma.cpp \
	kernel/mm/mm.cpp \
	kernel/sync/rcu.cpp \
	kernel/sched/sched.cpp \
	kernel/proc/elf.cpp \
	kernel/proc/syscall.cpp \
	kernel/fs/page_cache.cpp \
	kernel/fs/journal.cpp \
	kernel/fs/vfs.cpp \
	kernel/fs/tmpfs.cpp \
	kernel/fs/procfs.cpp \
	kernel/fs/minifs.cpp \
	kernel/fs/overlayfs.cpp \
	kernel/fs/pipe.cpp \
	kernel/fs/epoll.cpp \
	kernel/net/net.cpp \
	kernel/net/tcp_socket.cpp \
	kernel/init/kmain.cpp

USER_PHASE5_ELF := $(BUILD_DIR)/user_phase5.elf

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

.PHONY: all build run debug dump readelf test test-p0 test-p1 test-p2 test-p3 test-p4 test-p5 test-p6 test-p7 test-p8 clean help

all: build

build: $(KERNEL_ELF) $(KERNEL_BIN)

$(USER_PHASE5_ELF): user/phase5_test.cpp user/syscall_user.hpp user/user.ld
	@mkdir -p $(dir $@)
	$(CXX) $(TARGET_FLAGS) -Iuser -std=c++20 -ffreestanding -nostdlib -nostdinc++ \
		-fno-exceptions -fno-rtti -fno-pie -fno-stack-protector -Wall -Wextra -O2 \
		-c user/phase5_test.cpp -o $(BUILD_DIR)/user_phase5.o
	$(LD) -T user/user.ld -o $@ $(BUILD_DIR)/user_phase5.o
	@echo "[USR] Built $@"

$(BUILD_DIR)/kernel/proc/user_embed.o: kernel/proc/user_embed.S $(USER_PHASE5_ELF)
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

test: test-p8

clean:
	rm -rf $(BUILD_DIR)

help:
	@echo "minios build targets:"
	@echo "  make build    - Compile kernel.elf and kernel.bin"
	@echo "  make run      - Boot minios in QEMU (SMP=$(SMP), MEM=$(MEM))"
	@echo "  make test     - Run current phase Lab grader (Phase 1)"
	@echo "  make test-p0  - Run Phase 0 smoke test"
	@echo "  make test-p1  - Run Phase 1 Lab grader (Trap / Timer / Backtrace)"
	@echo "  make dump     - Disassemble kernel.elf to $(KERNEL_ASM)"
	@echo "  make readelf  - Inspect ELF section & program headers"
	@echo "  make debug    - Start QEMU paused for GDB/LLDB on port $(GDB_PORT)"
	@echo "  make clean    - Remove build artifacts"

-include $(DEPS)
