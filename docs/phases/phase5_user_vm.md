# Phase 5 深度解析：用户态 (U-Mode)、ELF64 加载、系统调用与现代虚拟内存（VMA + Demand Paging + COW `fork` + `mmap`）

> **Git 分支**：`course/lesson-05` | **验收命令**：`make test-p5`（在 QEMU 4 核上加载真实独立编译的 RISC-V ELF64 用户态程序！）

---

## 一、U-Mode ↔ S-Mode 切换的黄金不变式 (`sscratch`)

对照 Linux `arch/riscv/kernel/entry.S`，[trap_entry.S](../../kernel/src/arch/riscv64/trap/trap_entry.S) 严格维持：
- **在 S-Mode 运行时**：`sscratch == 0`，`tp == PerCpu*`；
- **在 U-Mode 运行时**：`sscratch == PerCpu*`，`tp == user_tp`；
- 进入 `kernel_trap_entry` 第一条指令执行 `csrrw tp, sscratch, tp`：
  - 若交换后 `tp != 0`，立即判定来自 **U-Mode** → 从 `PerCpu::kernel_sp` 切回内核栈、清 `sscratch = 0`、保存完整用户 `TrapFrame`；
  - 若交换后 `tp == 0`，判定来自 **S-Mode** → 换回 `tp`，留在当前内核栈。
- 退出 `ret_from_trap` 时检查 `sstatus.SPP`：返回 U-Mode 前把 `PerCpu*` 存进 `sscratch`、把用户 `sp` 放到最后恢复、执行 `sret` 原子降权！

---

## 二、现代虚拟内存三大核心机制 (`kernel/src/mm/vma.cpp` 与 `kernel/src/mm/page_fault.cpp`)

1. **`MmStruct` + `VmArea` (VMA)**：
   - Sv39 根页表的第 0 到 255 项归进程私有，覆盖低 256 GiB。第 256 到 511 项共享内核映射，用户态不可访问。
   - `mm_mmap_anon` 按地址查找空隙，`mm_munmap` 可解除一段映射的中间部分。重新映射时检查相邻区间能否合并，详见[内存实验](../limits.md#复现实验)。
2. **懒分配 (Demand Paging)**：
   - `sys_mmap()` **绝不立刻分配物理页**，只登记一个 `VmArea`；直到用户代码首次读写该地址触发 `EXC_STORE_PAGE_FAULT` / `EXC_LOAD_PAGE_FAULT`，`mm::do_page_fault()` 才现场向 Buddy 要一张零页填进 Sv39 页表并重试指令！
3. **写时复制 (Copy-on-Write `fork`)**：
   - `sys_fork()` 调用 `sv39::clone_user_cow()`：把父进程中可写的私有用户页去掉 `MINIOS_MM_PTE_WRITE_MASK`、打上 `MINIOS_MM_PTE_COW_MASK`（RSW bit 8）、物理页 `refcount++` 共享给子进程，并广播跨核 **TLB Shootdown (`sbi::remote_sfence_vma`)**；
   - 子进程首次写入时触发 Store Page Fault：`do_page_fault()` 发现 `refcount > 1`，才真正拷贝 4 KiB 私有页并递减原页引用计数；待子进程退出后父进程再写时发现 `refcount == 1`，直接原地恢复 `MINIOS_MM_PTE_WRITE_MASK` 零拷贝升级！

---

## 三、安全用户态拷贝 (`sstatus.SUM`) 与 Linux 对照

- RISC-V 硬件默认禁止 S-Mode 直接解引用 `MINIOS_MM_PTE_USER_MASK` 页面（防内核被骗执行/篡改用户态数据）。[user_access.cpp](../../kernel/src/proc/user_access.cpp) 使用 RAII `UserAccessGuard` 仅在 `copy_from_user` / `copy_to_user` 区间内短暂置位 `sstatus.SUM` 。拷贝前会逐页验证权限并处理合法缺页，空洞会返回错误。
- **Linux 对照**：`fs/binfmt_elf.c`、`mm/memory.c` (`do_wp_page`)、`mm/mmap.c`、`kernel/fork.c`、`arch/riscv/include/asm/uaccess.h`。
