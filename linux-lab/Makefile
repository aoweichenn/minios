# Topic E: Dual-Track QEMU + GDB Lab (minios <-> Linux 6.x RISC-V 64)

QEMU      := qemu-system-riscv64
GDB       := $(shell command -v riscv64-unknown-elf-gdb || command -v gdb-multiarch || command -v gdb || command -v lldb)
MINIOS_ELF := ../build/kernel.elf

LINUX_DIR  := artifacts
LINUX_IMG  := $(LINUX_DIR)/Image
LINUX_VML  := $(LINUX_DIR)/vmlinux
INITRD     := $(LINUX_DIR)/initramfs.cpio.gz

SMP        ?= 4
MEM        ?= 512M

.PHONY: help debug-minios gdb-minios debug-linux gdb-linux check-linux

help:
	@echo "Dual-Track RISC-V 64 Kernel Comparison Lab:"
	@echo "  make debug-minios  - Boot minios paused on tcp::1234"
	@echo "  make gdb-minios    - Attach debugger to minios with Topic E breakpoints"
	@echo "  make debug-linux   - Boot real Linux 6.x RISC-V Image paused on tcp::1235"
	@echo "  make gdb-linux     - Attach debugger to real Linux vmlinux with matching breakpoints"

debug-minios:
	$(MAKE) -C .. debug SMP=$(SMP) GDB_PORT=1234

gdb-minios:
	@if echo "$(GDB)" | grep -q lldb; then \
		$(GDB) $(MINIOS_ELF) -o "gdb-remote localhost:1234"; \
	else \
		$(GDB) $(MINIOS_ELF) -ex "target remote :1234" -x gdb_compare.gdb; \
	fi

check-linux:
	@test -f "$(LINUX_IMG)" || (echo "[ERR] Place RISC-V Linux Image at $(LINUX_IMG) first (see linux-lab/README.md)" && exit 1)

debug-linux: check-linux
	$(QEMU) -machine virt -bios default -nographic -smp $(SMP) -m $(MEM) \
		-kernel $(LINUX_IMG) \
		$(if $(wildcard $(INITRD)),-initrd $(INITRD),) \
		-append "console=ttyS0 earlycon=sbi nokaslr" \
		-gdb tcp::1235 -S

gdb-linux:
	@test -f "$(LINUX_VML)" || (echo "[ERR] Place vmlinux with DWARF info at $(LINUX_VML)" && exit 1)
	@if echo "$(GDB)" | grep -q lldb; then \
		$(GDB) $(LINUX_VML) -o "gdb-remote localhost:1235"; \
	else \
		$(GDB) $(LINUX_VML) -ex "target remote :1235" -x gdb_linux.gdb; \
	fi
