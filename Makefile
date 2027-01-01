#minios — RV64GC, C++ 20
LLVM_BIN ?= $(if $(wildcard /opt/homebrew/opt/llvm/bin/clang++),/opt/homebrew/opt/llvm/bin,/usr/bin)
CXX      := $(LLVM_BIN)/clang++
LD       := $(if $(wildcard $(LLVM_BIN)/ld.lld),$(LLVM_BIN)/ld.lld,ld.lld)
OBJCOPY  := $(LLVM_BIN)/llvm-objcopy
OBJDUMP  := $(LLVM_BIN)/llvm-objdump
READELF  := $(LLVM_BIN)/llvm-readelf
FORMAT   := $(LLVM_BIN)/clang-format
TIDY     := $(LLVM_BIN)/clang-tidy
QEMU     ?= qemu-system-riscv64
PYTHON   ?= python3
XELATEX  ?= $(if $(wildcard /Library/TeX/texbin/xelatex),/Library/TeX/texbin/xelatex,xelatex)

SMP       ?= 4
MEM       ?= 4G
export MEM
QEMU_MACHINE := -machine virt
ifeq ($(SPARSE_RAM),1)
QEMU_MACHINE := -machine virt,memory-backend=ram -object memory-backend-ram,id=ram,size=$(MEM),reserve=off
endif
GDB_PORT  ?= 1234
INTERACTIVE ?= 0
BUILD_DIR ?= $(if $(filter 1,$(INTERACTIVE)),build/interactive,build)
#单独的输出目录避免在切换自测配置时复用旧目标文件。
BOOT_TESTS ?= 1
ifeq ($(BOOT_TESTS),0)
override BUILD_DIR := $(if $(findstring /no-boot-tests/,$(BUILD_DIR)/),$(BUILD_DIR),$(BUILD_DIR)/no-boot-tests)
else ifneq ($(BOOT_TESTS),1)
$(error BOOT_TESTS must be 0 or 1)
endif
RUN_IMG   := $(BUILD_DIR)/run-20.img
SHELL_IMG := $(BUILD_DIR)/disk-20.img

KERNEL_ELF    := $(BUILD_DIR)/kernel.elf
KERNEL_BIN    := $(BUILD_DIR)/kernel.bin
KERNEL_ASM    := $(BUILD_DIR)/kernel.asm
LINKER_SCRIPT := kernel/src/arch/riscv64/kernel.ld

TARGET_FLAGS := --target=riscv64-unknown-none-elf -march=rv64gc -mabi=lp64d -mcmodel=medany
INCLUDES     := -Ikernel/include -Ishared/include
CXXFLAGS := $(TARGET_FLAGS) $(INCLUDES) -std=c++20 -ffreestanding -nostdlib -nostdinc++ \
	-fcheck-new -fno-exceptions -fno-rtti -fno-threadsafe-statics -fno-use-cxa-atexit \
	-fno-pie -fno-stack-protector -fno-omit-frame-pointer \
	-Wall -Wextra -Wpedantic -Werror=return-type -Wimplicit-fallthrough -Wframe-larger-than=2048 -g -O2 -MMD -MP
ASFLAGS := $(TARGET_FLAGS) $(INCLUDES) -g -MMD -MP
LDFLAGS := -T $(LINKER_SCRIPT) --gc-sections -Map=$(BUILD_DIR)/kernel.map

ifeq ($(INTERACTIVE),1)
CXXFLAGS += -DMINIOS_SHELL_UART_INTERACTIVE_ENABLED=1
endif

#Compile - time data - structure plugins.Set to 0 to keep the simple baseline.
VMA_RB_TREE ?= 1
PAGE_CACHE_RADIX_TREE ?= 1
ifneq ($(filter 0 1,$(VMA_RB_TREE)),)
else
$(error VMA_RB_TREE must be 0 or 1)
endif
ifneq ($(filter 0 1,$(PAGE_CACHE_RADIX_TREE)),)
else
$(error PAGE_CACHE_RADIX_TREE must be 0 or 1)
endif
ifeq ($(VMA_RB_TREE),1)
CXXFLAGS += -DMINIOS_MM_VMA_RB_TREE_ENABLED
endif
ifeq ($(PAGE_CACHE_RADIX_TREE),1)
CXXFLAGS += -DMINIOS_FS_PAGE_CACHE_RADIX_TREE_ENABLED
endif

PAGE_CACHE_BENCH ?= 0
ifeq ($(PAGE_CACHE_BENCH),1)
CXXFLAGS += -DMINIOS_FS_PAGE_CACHE_BENCH_ENABLED
endif

#显式列出本课参与链接的源文件，保留入口和对象的次序。
ASM_SRCS := \
	kernel/src/arch/riscv64/boot/entry.S \
	kernel/src/arch/riscv64/trap/trap_entry.S \
	kernel/src/sched/switch.S \
	kernel/src/proc/user_embed.S

CXX_SRCS := \
	kernel/src/arch/riscv64/sbi.cpp \
	kernel/src/arch/riscv64/percpu.cpp \
	kernel/src/arch/riscv64/smp.cpp \
	kernel/src/arch/riscv64/trap/trap.cpp \
	kernel/src/arch/riscv64/trap/timer.cpp \
	kernel/src/drivers/uart.cpp \
	kernel/src/drivers/plic.cpp \
	kernel/src/drivers/virtio_blk.cpp \
	kernel/src/drivers/random.cpp \
	kernel/src/drivers/virtio_net.cpp \
	kernel/src/lib/string.cpp \
	kernel/src/lib/hash.cpp \
	kernel/src/lib/crypto.cpp \
	kernel/src/lib/hmac_drbg.cpp \
	kernel/src/lib/pkcs7.cpp \
	kernel/src/lib/format.cpp \
	kernel/src/lib/kprintf.cpp \
	kernel/src/lib/panic.cpp \
	kernel/src/mm/memory_map.cpp \
	kernel/src/mm/dtb_reader.cpp \
	kernel/src/mm/dtb.cpp \
	kernel/src/mm/page_plan.cpp \
	kernel/src/mm/page_index.cpp \
	kernel/src/mm/buddy.cpp \
	kernel/src/mm/hugetlb.cpp \
	kernel/src/mm/sv39.cpp \
	kernel/src/mm/slub.cpp \
	kernel/src/mm/vmscan.cpp \
	kernel/src/mm/kasan.cpp \
	kernel/src/mm/page_fault.cpp \
	kernel/src/mm/vma.cpp \
	kernel/src/mm/mm.cpp \
	kernel/src/sync/rcu.cpp \
	kernel/src/sync/pi_mutex.cpp \
	kernel/src/sched/fair_queue.cpp \
	kernel/src/sched/process.cpp \
	kernel/src/sched/sched.cpp \
	kernel/src/proc/seccomp.cpp \
	kernel/src/proc/seccomp_notify.cpp \
	kernel/src/proc/pidfd.cpp \
	kernel/src/proc/coredump.cpp \
	kernel/src/proc/usermode_helper.cpp \
	kernel/src/proc/linux_abi.cpp \
	kernel/src/proc/linux_namespace.cpp \
	kernel/src/proc/linux_ipc.cpp \
	kernel/src/proc/linux_sysvipc.cpp \
	kernel/src/proc/linux_epoll.cpp \
	kernel/src/proc/linux_socket.cpp \
	kernel/src/proc/linux_io.cpp \
	kernel/src/proc/linux_lock.cpp \
	kernel/src/proc/linux_signal.cpp \
	kernel/src/proc/linux_threads.cpp \
	kernel/src/proc/linux_timer.cpp \
	kernel/src/proc/elf.cpp \
	kernel/src/proc/container_demo.cpp \
	kernel/src/proc/container.cpp \
	kernel/src/proc/cpuset.cpp \
	kernel/src/proc/io_dispatch.cpp \
	kernel/src/proc/keyctl_pkey.cpp \
	kernel/src/proc/memory_control.cpp \
	kernel/src/proc/ipc.cpp \
	kernel/src/proc/userns.cpp \
	kernel/src/proc/user_access.cpp \
	kernel/src/proc/file_calls.cpp \
	kernel/src/proc/system_info.cpp \
	kernel/src/proc/exec.cpp \
	kernel/src/proc/programs.cpp \
	kernel/src/proc/syscall.cpp \
	kernel/src/fs/page_cache.cpp \
	kernel/src/fs/journal.cpp \
	kernel/src/fs/cache_io.cpp \
	kernel/src/fs/verity.cpp \
	kernel/src/fs/keyring.cpp \
	kernel/src/fs/fd_table.cpp \
	kernel/src/fs/vfs.cpp \
	kernel/src/fs/output.cpp \
	kernel/src/fs/tmpfs.cpp \
	kernel/src/fs/procfs.cpp \
	kernel/src/fs/proc_maps.cpp \
	kernel/src/fs/build_id.cpp \
	kernel/src/fs/nsfs.cpp \
	kernel/src/fs/cgroupfs.cpp \
	kernel/src/fs/devfs.cpp \
	kernel/src/fs/minifs.cpp \
	kernel/src/fs/overlayfs.cpp \
	kernel/src/fs/cowfs.cpp \
	kernel/src/fs/pipe.cpp \
	kernel/src/fs/watch_queue.cpp \
	kernel/src/fs/epoll.cpp \
	kernel/src/net/net.cpp \
	kernel/src/net/forward.cpp \
	kernel/src/net/ipsec.cpp \
	kernel/src/net/netlink_xfrm.cpp \
	kernel/src/net/pfkey.cpp \
	kernel/src/net/tcp_socket.cpp \
	kernel/src/net/unix_socket.cpp \
	kernel/src/net/dns.cpp \
	kernel/src/net/dns_wire.cpp \
	kernel/src/net/http_server.cpp \
	kernel/src/net/http_wire.cpp \
	kernel/src/net/http.cpp \
	kernel/src/io/io_uring.cpp \
	kernel/src/bpf/minibpf.cpp \
	shared/src/command.cpp \
	shared/src/path.cpp \
	kernel/src/shell/shell.cpp \
	kernel/src/init/boot.cpp \
	kernel/src/tests/memory.cpp \
	kernel/src/tests/reclaim.cpp \
	kernel/src/tests/smp.cpp \
	kernel/src/tests/scheduler.cpp \
	kernel/src/tests/process.cpp \
	kernel/src/tests/filesystems.cpp \
	kernel/src/tests/network.cpp \
	kernel/src/tests/forward.cpp \
	kernel/src/tests/events.cpp \
	kernel/src/tests/bpf.cpp \
	kernel/src/tests/io.cpp \
	kernel/src/tests/shell.cpp \
	kernel/src/tests/user_exec.cpp \
	kernel/src/tests/snapshots.cpp \
	kernel/src/tests/containers.cpp \
	kernel/src/tests/linux_abi.cpp \
	kernel/src/tests/interrupts.cpp \
	kernel/src/init/kmain.cpp

COLD_SRC ?= kernel/src/tests/cold.cpp
ifeq ($(COLD_TEST),1)
CXXFLAGS += -DMINIOS_FS_COLD_TEST_ENABLED
CXX_SRCS := $(filter-out kernel/src/tests/%,$(CXX_SRCS)) $(COLD_SRC)
else ifneq ($(filter 1,$(SQLITE_FAULT_TEST) $(SQLITE_STRESS_TEST)),)
CXXFLAGS += -DMINIOS_PROC_LINUX_SQLITE_LAB_ENABLED=1
ifeq ($(SQLITE_STRESS_TEST),1)
CXXFLAGS += -DMINIOS_FS_SQLITE_STRESS_TEST_ENABLED=1
else
CXXFLAGS += -DMINIOS_FS_SQLITE_FAULT_TEST_ENABLED=1
endif
ASFLAGS += -DMINIOS_PROC_LINUX_SQLITE_LAB_ENABLED=1
CXX_SRCS := $(filter-out kernel/src/tests/%,$(CXX_SRCS)) kernel/src/tests/sqlite_fault.cpp
else ifeq ($(BOOT_TESTS),0)
CXX_SRCS := $(filter-out kernel/src/tests/%,$(CXX_SRCS))
else
CXXFLAGS += -DMINIOS_INIT_BOOT_TESTS_ENABLED=1
endif

OBJS := $(patsubst %.S,$(BUILD_DIR)/%.o,$(ASM_SRCS)) \
	$(patsubst %.cpp,$(BUILD_DIR)/%.o,$(CXX_SRCS))

.PHONY: all build run debug dump readelf clean help compdb format check-layers
all: build
build: $(KERNEL_ELF) $(KERNEL_BIN)

USER_CXXFLAGS := $(TARGET_FLAGS) -Iuser/include -Ishared/include -std=c++20 -ffreestanding -nostdlib -nostdinc++ \
	-fno-builtin -fno-exceptions -fno-rtti -fno-pie -fno-stack-protector -Wall -Wextra -Wpedantic -Wimplicit-fallthrough -O2
ifeq ($(MEMORY_PRESSURE),1)
USER_CXXFLAGS += -DMINIOS_USER_TEST_PRESSURE_ENABLED
endif

USER_SRCS := user/src/container_test.cpp user/src/phase5_test.cpp user/src/ush.cpp user/src/hello.cpp user/src/crash.cpp user/src/runtime.cpp
USER_ELFS := $(BUILD_DIR)/user_container.elf $(BUILD_DIR)/user_phase5.elf $(BUILD_DIR)/user_ush.elf $(BUILD_DIR)/user_hello.elf $(BUILD_DIR)/user_crash.elf

$(BUILD_DIR)/user_command.o: shared/src/command.cpp shared/include/abi/command.hpp shared/include/abi/limits.hpp Makefile
	@mkdir -p $(dir $@)
	$(CXX) $(USER_CXXFLAGS) -c $< -o $@

$(BUILD_DIR)/user_path.o: shared/src/path.cpp shared/include/abi/path.hpp shared/include/abi/limits.hpp Makefile
	@mkdir -p $(dir $@)
	$(CXX) $(USER_CXXFLAGS) -c $< -o $@

$(BUILD_DIR)/user_runtime.o: user/src/runtime.cpp shared/include/abi/shell_io.hpp user/include/syscall_user.hpp shared/include/abi/syscall.hpp shared/include/abi/stat.hpp shared/include/abi/limits.hpp shared/include/abi/dirent.hpp Makefile
	@mkdir -p $(dir $@)
	$(CXX) $(USER_CXXFLAGS) -c $< -o $@

#phase5_test.cpp 对应的镜像名称由 user_embed.S 约定。
$(BUILD_DIR)/user_phase5.elf: user/src/phase5_test.cpp
$(BUILD_DIR)/user_container.elf: user/src/container_test.cpp
$(BUILD_DIR)/user_ush.elf: user/src/ush.cpp shared/include/abi/number.hpp $(BUILD_DIR)/user_path.o $(BUILD_DIR)/user_command.o
$(BUILD_DIR)/user_hello.elf: user/src/hello.cpp
$(BUILD_DIR)/user_crash.elf: user/src/crash.cpp
$(USER_ELFS): $(BUILD_DIR)/user_%.elf: $(BUILD_DIR)/user_runtime.o user/include/syscall_user.hpp shared/include/abi/syscall.hpp shared/include/abi/stat.hpp shared/include/abi/limits.hpp shared/include/abi/dirent.hpp user/src/user.ld Makefile
	@mkdir -p $(dir $@)
	$(CXX) $(USER_CXXFLAGS) -c $(filter %.cpp,$^) -o $(@:.elf=.o)
	$(LD) -T user/src/user.ld -o $@ $(@:.elf=.o) $(filter %.o,$^)

$(BUILD_DIR)/kernel/src/proc/user_embed.o: $(USER_ELFS)
$(BUILD_DIR)/kernel/src/proc/user_embed.o: ASFLAGS += -I$(BUILD_DIR)

$(KERNEL_ELF): $(OBJS) $(LINKER_SCRIPT)
	$(LD) $(LDFLAGS) -o $@ $(OBJS)
	@echo "[LD] Built $@"

$(KERNEL_BIN): $(KERNEL_ELF)
	$(OBJCOPY) -O binary $< $@
	@echo "[BIN] Built $@"

$(BUILD_DIR)/%.o: %.S Makefile
	@mkdir -p $(dir $@)
	$(CXX) $(ASFLAGS) -c $< -o $@

$(BUILD_DIR)/%.o: %.cpp Makefile
	@mkdir -p $(dir $@)
	$(CXX) $(CXXFLAGS) -c $< -o $@

QEMU_FLAGS := $(QEMU_MACHINE) -bios default -nographic -smp $(SMP) -m $(MEM) -kernel $(KERNEL_ELF)

#交互调试使用单独的磁盘。自动测试始终使用临时磁盘。
$(RUN_IMG):
	@mkdir -p $(dir $@)
	@$(PYTHON) scripts/disk.py "$@"

QEMU_FLAGS += -drive file=$(RUN_IMG),if=none,format=raw,id=hd0 -device virtio-blk-device,drive=hd0
QEMU_FLAGS += -netdev user,id=net0 -device virtio-net-device,netdev=net0
QEMU_FLAGS += -device virtio-rng-device

run: build $(RUN_IMG)
	$(QEMU) $(QEMU_FLAGS)

debug: build $(RUN_IMG)
	@echo "[DEBUG] QEMU waiting on tcp::$(GDB_PORT)"
	$(QEMU) $(QEMU_FLAGS) -gdb tcp::$(GDB_PORT) -S

dump: $(KERNEL_ELF)
	$(OBJDUMP) -d -S -C $< > $(KERNEL_ASM)
	@echo "[DUMP] Wrote disassembly to $(KERNEL_ASM)"

readelf: $(KERNEL_ELF)
	$(READELF) -S -l $<

.PHONY: shell
shell:
	$(MAKE) build INTERACTIVE=1 BUILD_DIR=$(BUILD_DIR)/interactive
	@$(PYTHON) scripts/disk.py "$(SHELL_IMG)"
	$(QEMU) $(QEMU_MACHINE) -bios default -nographic -smp $(SMP) -m $(MEM) \
		-drive file=$(SHELL_IMG),if=none,format=raw,id=hd0 \
		-device virtio-blk-device,drive=hd0 \
		-netdev user,id=net0 -device virtio-net-device,netdev=net0 \
		-device virtio-rng-device \
		-kernel $(BUILD_DIR)/interactive/kernel.elf

.PHONY: utm
utm:
	$(MAKE) build INTERACTIVE=1 BUILD_DIR=$(BUILD_DIR)/interactive
	@$(PYTHON) scripts/make_utm.py --kernel "$(BUILD_DIR)/interactive/kernel.elf" "$(BUILD_DIR)/minios.utm"

#每个阶段的断言独立，按本课内核实际需要选择设备。
PHASES := 0 1 2 3 4 5 6 7 8 9
PHASE_TARGETS := $(addprefix test-p,$(PHASES))
.PHONY: test test-all $(PHASE_TARGETS)
test: test-p9 test-shell compdb test-lab

$(PHASE_TARGETS): test-p%: build
	@QEMU="$(QEMU)" $(PYTHON) scripts/test_phase$*.py "$(KERNEL_ELF)"

.PHONY: check-user-probes
check-user-probes:
	@$(CXX) $(USER_CXXFLAGS) -DMINIOS_USER_TEST_PRESSURE_ENABLED -DMINIOS_USER_RECLAIM_TEST_ENABLED -fsyntax-only user/src/phase5_test.cpp

test-all: test-dtb check-user-probes check-ide build check-layers check-headers check-contracts check-constants check-flow test-host compdb test-shell test-lab test-http
	@QEMU="$(QEMU)" $(PYTHON) scripts/qemu_test.py "$(KERNEL_ELF)"

ifeq ($(VMA_BENCH),1)
CXXFLAGS += -DMINIOS_MM_VMA_BENCH_ENABLED
endif
.PHONY: test-vma
test-vma:
	@$(MAKE) --no-print-directory BUILD_DIR="$(BUILD_DIR)/vma" VMA_BENCH=1 TIMEOUT_SEC=120 test-p5

ifeq ($(RECLAIM_TEST),1)
CXXFLAGS += -DMINIOS_MM_RECLAIM_TEST_ENABLED
USER_CXXFLAGS += -DMINIOS_USER_RECLAIM_TEST_ENABLED
endif
.PHONY: test-reclaim
test-reclaim:
	@$(MAKE) --no-print-directory BUILD_DIR="$(BUILD_DIR)/reclaim" MEM=128M RECLAIM_TEST=1 TIMEOUT_SEC=120 test-p5

.PHONY: test-pressure
test-pressure:
	@$(MAKE) --no-print-directory BUILD_DIR="$(BUILD_DIR)/pressure" MEM=128M MEMORY_PRESSURE=1 TIMEOUT_SEC=90 test-p5

.PHONY: test-boot
test-boot:
	$(MAKE) --no-print-directory build BOOT_TESTS=0 INTERACTIVE=0 BUILD_DIR=$(BUILD_DIR)/smoke/no-boot-tests
	@QEMU="$(QEMU)" $(PYTHON) scripts/check_boot.py "$(BUILD_DIR)/smoke/no-boot-tests/kernel.elf"

.PHONY: test-dtb
test-dtb: build
	@QEMU="$(QEMU)" $(PYTHON) scripts/test_dtb.py "$(KERNEL_ELF)"

.PHONY: test-host check-headers check-constants check-contracts
.PHONY: check-flow
check-flow:
	@$(PYTHON) scripts/check_flow.py

check-constants:
	@$(PYTHON) scripts/check_constants.py

check-contracts:
	@$(PYTHON) scripts/check_cpp_contracts.py "$(CXX)" "$(CXXFLAGS)"

check-headers:
	@$(PYTHON) scripts/check_headers.py "$(CXX)" "$(CXXFLAGS)" "$(USER_CXXFLAGS)"

test-host:
	@$(PYTHON) -m unittest discover -s scripts -p 'test_*.py'

.PHONY: test-http
test-http: test-shell
	@QEMU="$(QEMU)" $(PYTHON) scripts/test_http.py "$(BUILD_DIR)/interactive/kernel.elf"

.PHONY: test-shell
test-shell:
	$(MAKE) build INTERACTIVE=1 BUILD_DIR=$(BUILD_DIR)/interactive
	@QEMU="$(QEMU)" $(PYTHON) scripts/test_shell.py "$(BUILD_DIR)/interactive/kernel.elf"

.PHONY: test-lab
test-lab: build
	@$(PYTHON) scripts/test_lab.py "$(KERNEL_ELF)"

#大核数实验隔离编译产物，C++ 与汇编必须使用相同的启动栈数量。
ifeq ($(WIDE_SMP),1)
CXXFLAGS += -DMINIOS_ARCH_SMP_HART_LIMIT=128
ASFLAGS += -DMINIOS_ARCH_SMP_HART_LIMIT=128
endif
STRESS_ROUNDS ?= 3
.PHONY: test-stress
test-stress: build
	@QEMU="$(QEMU)" $(PYTHON) scripts/test_stress.py "$(KERNEL_ELF)" --rounds "$(STRESS_ROUNDS)"

.PHONY: test-smp test-smp-wide
test-smp-wide:
	@$(MAKE) --no-print-directory BUILD_DIR="$(BUILD_DIR)/smp128" WIDE_SMP=1 SMP=65 test-smp

test-smp: build
	@QEMU="$(QEMU)" $(PYTHON) scripts/test_smp.py "$(KERNEL_ELF)" "$(SMP)"

check-layers:
	@$(PYTHON) scripts/check_layers.py

.PHONY: check-ide
check-ide: compdb
	@$(PYTHON) scripts/check_ide.py $(CXX_SRCS) $(USER_SRCS)

compdb:
	@$(PYTHON) scripts/gen_compdb.py "$(CXX)" "$(CXXFLAGS)" "$(USER_CXXFLAGS)" $(CXX_SRCS) $(USER_SRCS)

.PHONY: tidy check-format
tidy: compdb
	$(TIDY) -p . $(CXX_SRCS) $(USER_SRCS)

check-format:
	$(FORMAT) --dry-run --Werror $(wildcard linux-lab/*.cpp linux-lab/*.hpp) $(CXX_SRCS) $(USER_SRCS) $(wildcard kernel/include/*/*.hpp kernel/include/*/detail/*.hpp user/include/*.hpp shared/include/*/*.hpp)

format:
	@find kernel user shared linux-lab -type f \( -name '*.cpp' -o -name '*.hpp' \) -exec $(FORMAT) -i {} +

.PHONY: pdf book
pdf:
	@$(PYTHON) scripts/export_pdf.py

#教材排版需要两遍。把辅助文件留在构建目录，第二遍成功后再更新成书。
book:
	@mkdir -p "$(BUILD_DIR)/book"
	@cd docs/book && "$(XELATEX)" -interaction=nonstopmode -halt-on-error -output-directory="$(abspath $(BUILD_DIR)/book)" main.tex
	@cd docs/book && "$(XELATEX)" -interaction=nonstopmode -halt-on-error -output-directory="$(abspath $(BUILD_DIR)/book)" main.tex
	@cp "$(BUILD_DIR)/book/main.pdf" docs/minios-book.pdf
	@echo "[BOOK] Built docs/minios-book.pdf (XeLaTeX + TikZ)"

#只清理构建产物，保留用户的磁盘、UTM 包和调试笔记。
clean:
	rm -f $(OBJS) $(OBJS:.o=.d) $(KERNEL_ELF) $(KERNEL_BIN) $(KERNEL_ASM) $(BUILD_DIR)/kernel.map $(USER_ELFS) $(USER_ELFS:.elf=.o) $(BUILD_DIR)/user_runtime.o $(BUILD_DIR)/user_path.o $(BUILD_DIR)/user_command.o
ifeq ($(INTERACTIVE),0)
	@$(MAKE) clean INTERACTIVE=1 BUILD_DIR=$(BUILD_DIR)/interactive
endif

help:
	@echo "make book / pdf - rebuild the textbook / lesson handouts"
	@echo "make build BOOT_TESTS=0  - skip the course self-tests at startup"
	@echo "make test-stress STRESS_ROUNDS=3 MEM=128M - repeat full boots on 1, 4 and 8 CPUs"
	@echo "make test-smp SMP=64 / test-smp-wide - check CPU bring-up and cross-word IPI"
	@echo "make test-vma   - measure 64, 1024 and 16384 mappings"
	@echo "make test-reclaim - low-memory writeback, swap and OOM on a 128 MiB guest"
	@echo "make prepare-linux / prepare-sqlite / prepare-tcc - fetch pinned test materials once"
	@echo "make test-linux - compare Linux and MiniOS outputs; make test-cold-cache - reordered/torn write recovery; make test-sqlite-fault - SQLite WAL power-loss faults"
	@echo "make test-sqlite-stress - measure SQLite WAL write-lock contention on MiniFS"
	@echo "make test-blkdebug - check VirtIO errors from QEMU's block backend"
	@echo "make build / run / debug / dump / readelf / clean"
	@echo "make test       - Python 3 + QEMU, Phase 9"
	@echo "make test-pressure - 3 rounds of 80 MiB on a 128 MiB guest"
	@echo "make test-boot  - boot a 128 MiB image without course tests"
	@echo "make test-dtb   - check split RAM and reserved physical pages"
	@echo "make test-pN    - select checks for N in $(PHASES)"
	@echo "make test-all   - run every phase available in this lesson"
	@echo "make check-flow - check branch and loop conditions"
	@echo "make check-constants - validate constant names"
	@echo "make check-layers / check-headers / check-contracts / compdb / tidy / check-format / format / test-host / test-shell / test-lab"
	@echo "VMA_RB_TREE=0 / PAGE_CACHE_RADIX_TREE=0 - disable compile-time data-structure plugins"
	@echo "PAGE_CACHE_BENCH=1 - print page-cache lookup benchmark ticks at boot"
	@echo "make shell / utm    - build a separate interactive image"

-include $(OBJS:.o=.d)

$(BUILD_DIR)/linux_raw.elf: linux-lab/smoke.S Makefile
	@mkdir -p $(dir $@)
	$(CXX) $(TARGET_FLAGS) -nostdlib -static -fuse-ld=lld -Wl,-e,_start $< -o $@

$(BUILD_DIR)/kernel/src/proc/user_embed.o: $(BUILD_DIR)/linux_raw.elf
ifeq ($(SERIAL_INDEX),1)
CXXFLAGS += -DMINIOS_NET_INDEX_SERIAL_ENABLED
endif

ifneq ($(filter 1,$(SQLITE_FAULT_TEST) $(SQLITE_STRESS_TEST)),)
$(BUILD_DIR)/kernel/src/proc/user_embed.o: $(BUILD_DIR)/linux_sqlite.elf
endif

ifeq ($(LINUX_TEST),1)
CXXFLAGS += -DMINIOS_PROC_LINUX_LAB_ENABLED
ASFLAGS += -DMINIOS_PROC_LINUX_LAB_ENABLED
$(BUILD_DIR)/kernel/src/proc/user_embed.o: $(BUILD_DIR)/linux_musl.elf $(BUILD_DIR)/linux_busybox.elf \
	$(BUILD_DIR)/linux_dyn.elf $(BUILD_DIR)/linux_dyn_missing.elf $(BUILD_DIR)/linux_dyn_lib.so \
	$(BUILD_DIR)/linux_ld_musl.so $(BUILD_DIR)/linux_sqlite.elf $(BUILD_DIR)/linux_tcc_bin \
	$(BUILD_DIR)/linux_tcc_lib $(BUILD_DIR)/linux_tcc_lib1 $(BUILD_DIR)/linux_tcc_libc \
	$(BUILD_DIR)/linux_tcc_crt1 $(BUILD_DIR)/linux_tcc_crti $(BUILD_DIR)/linux_tcc_crtn \
	$(BUILD_DIR)/linux_tcc_unistd_h $(BUILD_DIR)/linux_tcc_string_h $(BUILD_DIR)/linux_tcc_strings_h \
	$(BUILD_DIR)/linux_tcc_features_h $(BUILD_DIR)/linux_tcc_alltypes_h $(BUILD_DIR)/linux_tcc_posix_h
endif

LINUX_ROOT ?= $(HOME)/.cache/minios/rv64-alpine-3.22
SQLITE_ROOT ?= $(HOME)/.cache/minios/sqlite-amalgamation-3500400
TCC_ROOT ?= $(HOME)/.cache/minios/rv64-tcc-0.9.27
.PHONY: prepare-linux prepare-sqlite prepare-tcc test-linux
prepare-linux:
	@$(PYTHON) scripts/prepare_linux.py "$(LINUX_ROOT)" $(if $(LINUX_PACKAGES),--packages "$(LINUX_PACKAGES)")

prepare-sqlite:
	@$(PYTHON) scripts/prepare_sqlite.py "$(SQLITE_ROOT)" $(if $(SQLITE_ARCHIVE),--archive "$(SQLITE_ARCHIVE)")

prepare-tcc:
	@LLVM_BIN="$(LLVM_BIN)" $(PYTHON) scripts/prepare_tcc.py "$(TCC_ROOT)" --linux-root "$(LINUX_ROOT)" $(if $(TCC_PACKAGES),--packages "$(TCC_PACKAGES)")

test-linux:
	@QEMU="$(QEMU)" LLVM_BIN="$(LLVM_BIN)" SQLITE_ROOT="$(SQLITE_ROOT)" TCC_ROOT="$(TCC_ROOT)" $(PYTHON) scripts/test_linux.py "$(LINUX_ROOT)" --build "$(BUILD_DIR)/linux"

SCALE_ROUNDS ?= 5
.PHONY: test-scale
test-scale:
	@$(MAKE) --no-print-directory BUILD_DIR="$(BUILD_DIR)/scale/serial" SERIAL_INDEX=1 test-linux
	@$(MAKE) --no-print-directory BUILD_DIR="$(BUILD_DIR)/scale/sharded" SERIAL_INDEX=0 test-linux
	@QEMU="$(QEMU)" $(PYTHON) scripts/test_scale.py "$(BUILD_DIR)/scale" --rounds "$(SCALE_ROUNDS)"

.PHONY: test-sqlite-fault test-sqlite-stress
test-sqlite-fault:
	@QEMU="$(QEMU)" LLVM_BIN="$(LLVM_BIN)" SQLITE_ROOT="$(SQLITE_ROOT)" $(PYTHON) scripts/test_sqlite_fault.py "$(LINUX_ROOT)" --build "$(BUILD_DIR)/sqlite-fault"

test-sqlite-stress:
	@QEMU="$(QEMU)" LLVM_BIN="$(LLVM_BIN)" SQLITE_ROOT="$(SQLITE_ROOT)" $(PYTHON) scripts/test_sqlite_stress.py "$(LINUX_ROOT)" --build "$(BUILD_DIR)/sqlite-stress"

.PHONY: test-cold test-cold-cache test-blkdebug
test-blkdebug:
	@$(MAKE) --no-print-directory BUILD_DIR="$(BUILD_DIR)/blkdebug" COLD_TEST=1 COLD_SRC=kernel/src/tests/blkdebug.cpp build
	@QEMU="$(QEMU)" $(PYTHON) scripts/test_blkdebug.py "$(BUILD_DIR)/blkdebug/kernel.elf"

test-cold:
	@$(MAKE) --no-print-directory BUILD_DIR="$(BUILD_DIR)/cold" COLD_TEST=1 build
	@QEMU="$(QEMU)" $(PYTHON) scripts/test_cold.py "$(BUILD_DIR)/cold/kernel.elf"

test-cold-cache:
	@$(MAKE) --no-print-directory BUILD_DIR="$(BUILD_DIR)/cold-cache" COLD_TEST=1 COLD_SRC=kernel/src/tests/cold_cache.cpp build
	@QEMU="$(QEMU)" $(PYTHON) scripts/test_cold_cache.py "$(BUILD_DIR)/cold-cache/kernel.elf"
