# Lesson 05：用户态 ELF64 进程与现代虚拟内存（U-Mode / sscratch / Syscall / VMA / Demand Paging / COW fork / mmap）

> - **Git 标签**：`lesson-05`
> - **核心文件**：`kernel/arch/riscv64/trap/trap_entry.S`、`kernel/arch/riscv64/trap/trap.cpp`、`kernel/mm/vma.cpp`、`kernel/mm/include/mm/vma.hpp`、`kernel/proc/elf.cpp`、`kernel/proc/syscall.cpp`、`kernel/proc/user_embed.S`、`user/user.ld`、`user/syscall_user.hpp`、`user/phase5_test.cpp`
> - **对标 Linux 6.x 源码**：`arch/riscv/kernel/entry.S`、`fs/binfmt_elf.c`、`mm/mmap.c`、`mm/memory.c`（`handle_mm_fault` / `do_wp_page`）、`kernel/fork.c`、`arch/riscv/lib/uaccess.S`
> - **本课验收命令**：`make clean && make build && make test-p5`

---

## 1. 为什么需要这一层？（问题与架构）

前 5 课里，所有代码都跑在拥有最高权限的**内核态（S-Mode, Supervisor Mode）**——如果其中任何一行代码解引用了空指针、越界写坏了页表，整台操作系统就会当场宕机（Kernel Panic）。现实中的应用程序（浏览器、数据库、Shell）绝不能被允许直接操作硬件或偷看内核内存！

**操作系统如何给每个 App 打造一座既安全又高效的"独立沙盒"？**
用生活中的**酒店大楼**来类比再合适不过：
- **硬件特权级隔离（U-Mode vs S-Mode）**：用户态（**U-Mode, User Mode**）就像普通住客，只能在自己房间里活动，没有前台权限；一旦想点餐、开新房间或写屏幕（I/O、分配内存、创建进程），必须按响房间里的呼叫铃——执行一条 **`ecall`（系统调用）**指令，让硬件自动切换进前台服务台（**S-Mode 内核**）审核并代办。
- **独立门牌视野（每进程独立 Sv39 页表 + VMA）**：每个进程都有一套专属的虚拟地址空间（`0x4000_0000 .. 0x8000_0000`，整整 1 GiB）。进程 A 的地址 `0x50000000` 和进程 B 的 `0x50000000` 在硬件 MMU 翻译下指向完全不同的物理内存条位置，彼此互不可见；如果住客企图强闯空地址或内核房间，硬件立刻拉响警报（**Page Fault 缺页异常**），内核果断以 `SIGSEGV (-11)` 终止该进程，**系统安然无恙**。
- **延迟分配（Demand Paging）与写时复制（Copy-on-Write `fork`）**：进程调用 `mmap()` 要 8 KiB 内存时，内核先只在"账本"（**VMA**）上记一笔"欠条"，一页物理内存都不给；直到程序真的第一次读写它、触发缺页异常时再当场发空白物理页。`fork()` 复制进程时更是绝不傻傻拷贝全部内存，而是把父子双方的页表都标为"只读 + `PTE_COW`"共享同一份物理页——**谁先写、再为谁现拆副本**！

```mermaid
sequenceDiagram
    participant U as "用户程序 (U-Mode, user_sp)"
    participant HW as "CPU 硬件 (sstatus / sscratch / satp)"
    participant ASM as "trap_entry.S (换内核栈)"
    participant K as "内核 (syscall.cpp / vma.cpp)"

    U->>HW: "执行 ecall (a7=SYS_MMAP) 或读写未映射地址"
    HW->>HW: "切换至 S-Mode, SPP=0, 跳入 kernel_trap_entry"
    HW->>ASM: "csrrw tp, sscratch, tp 识别来自 U-Mode!"
    ASM->>ASM: "保存 user_sp, 切到 PerCpu->kernel_sp, 压 288B TrapFrame"
    ASM->>K: "call trap_dispatch(tf)"
    K->>K: "SYS_MMAP 仅记 VMA / do_page_fault 懒分配或 COW 拆分"
    K-->>ASM: "返回 ret_from_trap"
    ASM->>ASM: "检查 SPP==0 -> 存 kernel_sp, sscratch=PerCpu*, 恢复 user_sp"
    ASM->>U: "sret (硬件降权回 U-Mode, 继续执行下条指令)"
```

---

## 2. 核心数据结构与硬件协议

### 2.1 进程虚拟地址空间划分（`kernel/mm/include/mm/vma.hpp` & `user/user.ld`）

还记得第 2 课留下的伏笔吗？Sv39 顶层页表 L2 每项管 1 GiB：索引 0 是 MMIO，索引 2+ 是内核与 RAM，**唯有索引 1（`0x4000_0000 .. 0x7FFF_FFFF`）留给每个用户进程完全私有**！

```text
高地址 0x8000_0000  USER_SPACE_END (2 GiB，以上为内核与物理 RAM，用户态不可访问 PTE_U=0)
       0x7FFF_F000  USER_STACK_TOP ── 用户栈顶（向下生长 128 KiB，预映射顶 2 页，深层按需缺页）
       ...          (空闲虚拟地址洞)
       0x5000_0000  USER_MMAP_BASE ── mmap() 向上分配区（Demand Paging 懒分配）
       0x4800_0000  USER_HEAP_BASE ── brk() 堆区
       0x4000_0000  USER_SPACE_START ─ 用户 ELF64 程序加载起点 (.text / .rodata / .data / .bss)
低地址 0x0000_0000  内核 MMIO 区 (PTE_U=0，用户访问立刻触发 SIGSEGV!)
```

### 2.2 账本结构：`MmStruct` 与 `VmArea`（`kernel/mm/include/mm/vma.hpp`）

- **`struct VmArea`**（对标 Linux `vm_area_struct`）：记录一段合法虚拟地址区间 `[start, end)` 与权限 `flags`（`VM_READ` / `VM_WRITE` / `VM_EXEC` / `VM_ANON` / `VM_SHARED` / `VM_FILE` / `VM_HUGEPAGE`）。它是缺页处理器的"合法性判决书"——只要出错地址不在任何 VMA 内，或越权写只读 VMA，就直接判 `SIGSEGV`。
- **`struct MmStruct`**（对标 Linux `mm_struct`）：代表一个进程的完整地址空间，内含保护锁 `IrqSpinLock lock`、专属页表根 `sv39::PageTable *page_table`、VMA 链表 `vmas`、`mmap_cursor`、`cpu_mask`（记录哪些核跑过它，用于精准 TLB Shootdown）以及 `demand_faults` / `cow_faults` 统计。

### 2.3 RISC-V 特权级切换不变量与安全硬件开关

- **`sscratch` 寄存器的妙用**：CPU 只有一个 S-Mode 陷入入口 `kernel_trap_entry`，如何瞬间判断是"用户态陷入"还是"内核态嵌套陷入"？内核维护铁律：
  - **在 S-Mode（内核态）时**：`sscratch == 0`，`tp == PerCpu*`；
  - **在 U-Mode（用户态）时**：`sscratch == PerCpu*`，`tp == 用户的 tp`。
  这样一进陷入入口，只要一条原子交换指令 `csrrw tp, sscratch, tp`：如果换进来的 `tp != 0`，就 100% 是从用户态来的，而且立刻免费拿到了 `PerCpu*`！
- **`sstatus.SUM`（Supervisor User Memory，bit 18）**：RISC-V 默认**禁止内核态直接读写带 `PTE_U` 标志的用户内存**（防止内核 Bug 被黑客诱导误操作用户指针）。内核只有在 `copy_from_user()` / `copy_to_user()` 经过地址范围合法性检查后，才用 RAII 守卫 `UserAccessGuard` 临时置位 `SUM`，拷贝完立刻清零。
- **系统调用约定（`user/syscall_user.hpp` & `kernel/proc/syscall.hpp`）**：用户态把系统调用号放入 `a7`（如 `SYS_WRITE=1`, `SYS_EXIT=3`, `SYS_GETPID=5`, `SYS_FORK=6`, `SYS_WAIT=7`, `SYS_MMAP=8`, `SYS_MUNMAP=9`），参数放入 `a0..a3`，执行 `ecall`，内核将结果写回 `tf->regs[10]`（即 `a0`）。

---

## 3. 关键代码逐段精读

### 3.1 `trap_entry.S`：U-Mode 陷入切栈与 `sret` 返回（逐行白话注解）

```asm
kernel_trap_entry:
    # 原子交换 tp 和 sscratch：
    #   若从用户态来，sscratch 里藏着 PerCpu*，交换后 tp!=0 且 sscratch 暂存了 user_tp！
    #   若从内核态来，sscratch 为 0，交换后 tp==0！
    csrrw tp, sscratch, tp
    bnez  tp, .Lfrom_user        # tp != 0 -> 跳去用户态处理分支

    # (S-Mode 陷入分支略：再 csrrw 换回来，直接在当前内核栈上压 TrapFrame)
    ...

.Lfrom_user:
    # 此时：tp == PerCpu*，sscratch == user_tp，sp == 不可信的 user_sp！
    sd    sp, PERCPU_USER_SP(tp)     # 1. 先把用户栈指针暂存到 PerCpu->user_sp（偏移 48）
    ld    sp, PERCPU_KERNEL_SP(tp)   # 2. 立刻切换到该线程专属的 16 KiB 安全内核栈顶（偏移 40）！
    addi  sp, sp, -TF_SIZE           # 3. 在内核栈上开辟 288 字节 TrapFrame 空间
    sd    x5, 5*8(sp)                # 4. 先保存用户的 t0 (x5)，腾出 x5 当临时搬运工
    ld    x5, PERCPU_USER_SP(tp)     # 5. 取回刚暂存的 user_sp
    sd    x5, 2*8(sp)                # 6. 写入 TrapFrame->regs[2] (x2=sp)
    csrrw x5, sscratch, zero         # 7. 取回 user_tp，同时把 sscratch 清零（维护 S-Mode 不变量！）
    sd    x5, 4*8(sp)                # 8. 写入 TrapFrame->regs[4] (x4=tp)
    # 接下来落入 .Lsave_rest 保存其余通用寄存器及 sstatus/sepc/stval/scause，并 call trap_dispatch

ret_from_trap:
    csrci sstatus, 2                 # 恢复期间严禁被中断打断（清 SIE 位）
    ld    t0, TF_SSTATUS(sp)         # 读取待恢复的 sstatus
    csrw  sstatus, t0                # 写入硬件 sstatus（其中 SPP=0 表示准备降权回 U-Mode）
    ld    t1, TF_SEPC(sp)            # 读取返回后的用户态指令地址 sepc
    csrw  sepc, t1                   # 写入硬件 sepc
    andi  t0, t0, SSTATUS_SPP_BIT    # 检查 SPP 位 (bit 8 = 0x100)
    bnez  t0, .Lret_to_kernel        # 若 SPP==1，走返回内核态分支

    # --- 准备降权返回 U-Mode ---
    addi  t0, sp, TF_SIZE            # 计算出内核栈顶（回收 288B TrapFrame 后的位置）
    sd    t0, PERCPU_KERNEL_SP(tp)   # 存入 PerCpu->kernel_sp，供下次用户陷入时取用
    csrw  sscratch, tp               # 把 PerCpu* 藏回 sscratch（维护 U-Mode 不变量！）
    # 恢复用户 x1, x3..x31（注意最后一条必须恢复 x2=user_sp，否则基址 sp 就丢了！）
    ...
    ld    x2, 2*8(sp)                # 恢复用户态栈指针 sp
    sret                             # 硬件原子执行：切换至 U-Mode + 开中断(SIE=SPIE) + PC=sepc！

# 新建/fork 出的用户进程首次上 CPU 时的启动跳板：
.global ret_from_fork_trampoline
ret_from_fork_trampoline:
    call finish_task_switch_c        # 同样必须先完成前任任务 prev 的防共栈收尾！
    j    ret_from_trap               # 借道标准陷入返回，直接 sret “空降”进用户态！
```

### 3.2 `elf.cpp` 与 `spawn_user_task()`：把独立编译的 ELF64 变成活进程

`Makefile` 用独立链接脚本 `user/user.ld` 把 `user/phase5_test.cpp` 链接在 `0x40000000` 生成 `build/user_phase5.elf`，再经 `user_embed.S` 的 `.incbin` 嵌入内核 `.rodata`。启动时：
1. `proc::elf::load()` 校验 ELF64 魔数 `\x7FELF`、`ELFCLASS64 (2)` 和架构 `EM_RISCV (243)`；
2. 遍历每个 `PT_LOAD` 程序头：按 `PF_R`/`PF_W`/`PF_X` 登记 VMA 并逐页映射到进程私有的 `mm->page_table`（自动带上 `PTE_U`），把 `[p_vaddr, p_vaddr + p_filesz)` 从镜像拷入物理页，超出 `p_filesz` 到 `p_memsz` 的 `.bss` 部分因 `alloc_page(zeroed=true)` 自动为零；
3. 注册 `[USER_STACK_TOP - 128 KiB, USER_STACK_TOP)` 用户栈 VMA，仅预映射顶 2 页（8 KiB）；
4. `sched::spawn_user_task()` 在新任务内核栈顶伪造一个初始 `TrapFrame`（`regs[2] = user_sp`、`sepc = entry_pc`、`sstatus = SSTATUS_SPIE` 即 `SPP=0, SPIE=1`），把 `ctx.ra = &ret_from_fork_trampoline`、`ctx.sp = tf`。当调度器第一次选中它时，便通过 `ret_from_trap` + `sret` 无缝空降到用户态 `_start()`！

### 3.3 `vma.cpp`：`do_page_fault()` 的按需分页与 COW 写时复制

当用户程序访问 `mmap()` 出来的地址或写入 `fork()` 后的共享页时，硬件触发 `EXC_LOAD/STORE/INST_PAGE_FAULT`，`trap_dispatch()` 调用 `mm::do_page_fault(cur->mm, tf->stval, tf->scause)`：
- **先查账本**：`VmArea *vma = mm_find_vma(mm, page_va)`，若不存在或写操作碰上只读 VMA，返回 `false` → `trap_dispatch()` 打印 `[sigsegv]` 并 `sched::exit_current(-11)` 杀死该进程。
- **匿名按需分页（Demand Paging，Case 5）**：PTE 尚未有效时，当场 `buddy::alloc_page(true)` 分配 1 页清零物理页，`sv39::map_page()` 映射并 `sfence_vma_addr(page_va)`，`++mm->demand_faults` 后返回 `true`——`sret` 会自动重新执行刚才那条访存指令，对用户程序完全透明！
- **写时复制（COW，Case 2）**：`fork_current_task()` 调用 `sv39::clone_user_cow()` 把父子可写页的 PTE 全部去掉 `PTE_W`、加上 `PTE_COW`（RSW bit 8），并给物理页 `buddy::get_page(pa)` 加引用计数。当任一方写入触发 Store Page Fault 时：
  ```cpp
  u32 refs = old_page->refcount.load(lib::MemoryOrder::Acquire);
  if (refs > 1) {
      // 多人共享：分配新物理页、整页 memcpy 拷贝、恢复 PTE_W、旧页 refcount--
      paddr_t new_pa = buddy::alloc_page(false);
      memcpy((void *)new_pa, (const void *)old_pa, PAGE_SIZE);
      *pte = sv39::pa_to_pte(new_pa, (*pte & 0x3FFULL & ~sv39::PTE_COW) | sv39::PTE_W | sv39::PTE_D);
      buddy::put_page(old_pa);
  } else {
      // 独占优化（refcount == 1）：别人已退出或已拆走，无需拷贝！原地恢复 PTE_W！
      *pte = (*pte & ~sv39::PTE_COW) | sv39::PTE_W | sv39::PTE_D;
  }
  arch::sfence_vma_addr(page_va);
  ```

---

## 4. 工程踩坑与设计权衡

1. **为什么 `syscall::dispatch()` 第一行就要把 `tf->sepc += 4`（先于 `fork` 执行）？**
   硬件在 `ecall` 陷入时把 `sepc` 指向 `ecall` 指令本身（且 `ecall` 永远是 4 字节标准指令）。如果不加 4，返回用户态会死循环重复发起系统调用。更微妙的是：**必须先加 4 再调用 `fork_current_task(tf)`**！因为 `fork` 会把父进程的 `TrapFrame` 原样拷贝给子进程（仅把 `child_tf->regs[10] = 0`），如果先 fork 后加 4，子进程醒来时 `sepc` 还指在 `ecall` 上，会再次执行 `fork()` 引发"子进程无限生孙子"的 Fork 炸弹！
2. **为什么必须在 `trap_dispatch()` 处理 `EXC_ECALL_U` 前 `arch::enable_irq()`？**
   陷入时硬件自动清零了 `sstatus.SIE`（关中断）。而 `SYS_WAIT` / `SYS_SLEEP` / `SYS_READ` 都是可能阻塞很久的系统调用——如果在关中断状态下执行阻塞等待，时钟中断进不来、整个核就僵死了。因此在调用 `proc::syscall::dispatch(tf)` 前打开中断，返回前关闭中断再交回 `ret_from_trap`。
3. **`copy_from_user()` 里为什么要双重防线：`user_range_valid()` + `sstatus.SUM`？**
   如果恶意用户程序调用 `write(1, 0x80200000, 4096)`（故意传一个内核内存地址当参数），内核态本身是有权读内核内存的！没有 `user_range_valid()` 检查 `[USER_SPACE_START, USER_SPACE_END)` 且防整数溢出（`addr + len < addr`），内核就会把自己的机密数据直接打印泄露给用户（经典 Confused Deputy 漏洞）。
4. **COW 独占优化（Sole-Owner Fast Path）与 TLB Shootdown**：
   观察 `user/phase5_test.cpp` 的精妙验证：子进程写 `buf[0]` 触发复制分裂后退出（物理页 `refcount` 从 2 降回 1）；随后父进程也写 `buf[0]`，虽然仍会触发一次 COW 缺页，但内核发现 `refcount == 1`，直接**原地摘掉 `PTE_COW`、恢复 `PTE_W`**，省去一次 4 KiB 分配与拷贝！此外，在 4 核 SMP 下 `mm_clone_cow()` 剥夺了父进程页表的 `PTE_W` 后，必须调用 `arch::smp::tlb_shootdown_mask(src_cpu_mask)` 通知曾经跑过父进程的其他核刷新 TLB，否则别的核 TLB 里还缓存着旧的可写表项，会静默绕过 COW 写坏子进程数据！
5. **绝不能相信用户传入的 `user_sp`**：
   即便用户程序把 `sp` 故意改成 `0x0` 或非法地址再执行 `ecall`，`trap_entry.S` 丝毫不往 `user_sp` 压栈，而是第一时间切到 `PerCpu->kernel_sp`，确保内核永不被恶意用户栈拖垮。

---

## 5. 与真实 Linux 6.x 内核源码对照

| 机制 | `minios` 实现 | Linux 6.x (RISC-V) 对应源码 | 忠实度与教学简化 |
| :--- | :--- | :--- | :--- |
| **U/S 陷入切栈** | `trap_entry.S` (`sscratch` ↔ `tp`) | `arch/riscv/kernel/entry.S` (`handle_exception`) | 100% 遵循 Linux RISC-V `sscratch` 不变量与 `SPP` 双路返回设计。 |
| **ELF64 加载** | `proc::elf::load()` (`proc/elf.cpp`) | `fs/binfmt_elf.c` (`load_elf_binary`) | 校验头、`PT_LOAD` 映射与 `.bss` 补零同构；Linux 还支持动态链接器 `PT_INTERP` 与 `auxv` 辅助向量。 |
| **地址空间与 VMA** | `MmStruct` / `VmArea` (`mm/vma.cpp`) | `mm_struct` / `vm_area_struct` (`mm/mmap.c`) | Linux 6.1+ 用 Maple Tree 索引海量 VMA 并在缺页时支持 Per-VMA Lock，本内核用链表保持实现精炼。 |
| **缺页与 COW** | `mm::do_page_fault()` (`mm/vma.cpp`) | `mm/memory.c` (`handle_mm_fault`, `do_wp_page`) | 完整涵盖权限审计、Demand Paging、COW 拷贝 + `refcount==1` 原地升级与定向 TLB Shootdown。 |
| **用户拷贝安全** | `copy_from_user()` + `UserAccessGuard(SUM)` | `arch/riscv/lib/uaccess.S` + 异常修复表 `__ex_table` | 均使用 `sstatus.SUM` 最小化窗口；Linux 额外使用 `__ex_table` 捕获拷贝中途的非法用户指针缺页并返回 `-EFAULT`。 |

---

## 6. 动手实验、GDB 观察点与思考题

### 动手实验

```bash
# 1. 切换到第 5 课并查看相对第 4 课的增量代码
git checkout lesson-05
git diff --stat lesson-04..lesson-05

# 2. 编译内核与独立用户态 ELF64，在 4 核 QEMU 上验收 U-Mode + Demand Paging + COW fork
make clean && make build && make test-p5

# 3. 检查独立编译出来的用户态 ELF64 段布局（起点应为 0x40000000）
llvm-readelf -l build/user_phase5.elf
```

### GDB 观察点

```gdb
target remote :1234
b mm::do_page_fault
b proc::syscall::dispatch
c
# 1) 首次命中 SYS_WRITE（打印 Hello from genuine RISC-V U-Mode ELF64 process!）
p tf->regs[17]          # a7 = 1 (SYS_WRITE)
p/x tf->sstatus         # bit 8 (SPP) 应为 0，证明真正来自硬件 U-Mode！
p/x tf->sepc            # 应位于 0x40000xxx 用户虚拟地址空间！

# 2) 继续直到命中 mmap 后的 Demand Paging 缺页（stval = 0x50000000）
c
p/x fault_va
p/x scause              # 15 = EXC_STORE_PAGE_FAULT

# 3) 继续到 fork 后的 COW 缺页，观察 refcount 从 2 拆分以及父进程 refcount==1 原地升级
c
p mm->demand_faults
p mm->cow_faults
```

### 思考题

1. 在 `user/phase5_test.cpp` 中，调用 `user::mmap(nullptr, 8192, PROT_READ | PROT_WRITE)` 申请了 2 页内存，随后写了 `buf[0]` 和 `buf[512]`。假设程序申请了 100 MiB 内存（`25600` 页）但只写入了前 4 个字节，在 Demand Paging 机制下，内核实际从 Buddy 分配了多少页物理内存？这为什么能让现代操作系统安全支持远超物理内存总量的虚拟地址空间？
2. 设想一个攻击者写了一个恶意用户程序，把 `sstatus` 的 `SPP` 改成 1 或者直接去执行特权指令 `csrw satp, zero`。在 RISC-V 硬件保护下，这行代码会在哪个瞬间被拦截？会触发哪种异常（`scause` 等于多少）？
3. 在 `do_page_fault()` 的 COW 路径中，为什么当 `refs > 1` 时，必须在把 `*pte` 指向 `new_pa` **之后**才调用 `buddy::put_page(old_pa)`？如果先 `put_page(old_pa)` 再 `memcpy(new_pa, old_pa, 4096)`，在多核并发环境下会发生什么灾难？
