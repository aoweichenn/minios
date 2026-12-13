# Lesson 05：用户态 ELF64 进程与现代虚拟内存（U-Mode / sscratch / Syscall / VMA / Demand Paging / COW fork / mmap）

> - **Git 标签**：`lesson-05`
> - **核心文件**：`kernel/arch/riscv64/trap/trap_entry.S`、`kernel/arch/riscv64/trap/trap.cpp`、`kernel/mm/vma.cpp`、`kernel/mm/include/mm/vma.hpp`、`kernel/proc/elf.cpp`、`kernel/proc/syscall.cpp`、`kernel/proc/user_embed.S`、`user/user.ld`、`user/syscall_user.hpp`、`user/phase5_test.cpp`
> - **对标 Linux 6.x 源码**：`arch/riscv/kernel/entry.S`、`fs/binfmt_elf.c`、`mm/mmap.c`、`mm/memory.c`（`handle_mm_fault` / `do_wp_page`）、`kernel/fork.c`、`arch/riscv/lib/uaccess.S`
> - **本课验收命令**：`make clean && make build && make test-p5`

---

## 1. 为什么需要这一层？（问题与架构）

这一课把单独链接的用户 ELF 嵌入内核，在 QEMU 上真正进入 U 态。先追一条 `ecall`，再追一条缺页的写指令。两条路径共用陷入入口，返回地址的处理方式却不同。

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
    ASM->>U: "sret (硬件降权回 U-Mode, 按保存的 sepc 继续)"
```

---

## 2. 核心数据结构与硬件协议

### 2.1 进程虚拟地址空间划分（`kernel/mm/include/mm/vma.hpp` & `user/user.ld`）

Sv39 每个根槽覆盖 1 GiB。本课让每个进程独立管理索引 1，下表只列出关键地址。各区间右端均不包含在内。

```text
0x8000_0000  用户窗口上界，之后是内核 RAM 映射所在的区域
0x7FFF_F000  栈上界，初始 sp 为 0x7FFF_EFF0
0x7FFF_D000  预映射的两张栈页从这里开始
0x7FFE_F000  64 KiB 栈 VMA 的下界
0x5000_0000  匿名分配游标的初值
0x4000_0000  用户窗口下界及本实验的代码起点
0x0000_0000  根索引 0 的一部分映射外设
```

装载器把最高可装载段的页对齐结束位置记入 `brk`。本课还没有提供增长堆的系统调用。

### 2.2 账本结构：`MmStruct` 与 `VmArea`（`kernel/mm/include/mm/vma.hpp`）

- **`struct VmArea`** 记录 `[start, end)` 与访问属性。本课定义 `VM_READ`、`VM_WRITE`、`VM_EXEC`、`VM_ANON`、`VM_SHARED`。本实验使用匿名私有映射。应分别检查地址区间、访问权限和现有叶项。
- **`struct MmStruct`**（对标 Linux `mm_struct`）：代表一个进程的完整地址空间，内含保护锁 `IrqSpinLock lock`、专属页表根 `sv39::PageTable *page_table`、VMA 链表 `vmas`、`mmap_cursor`以及 `demand_faults` / `cow_faults` 统计。

### 2.3 RISC-V 特权级切换不变量与安全硬件开关

- 内核正常执行时 `sscratch=0`，`tp` 指向本核的 `PerCpu`。用户程序执行时内核指针放在 `sscratch`，`tp` 归用户。入口用 `csrrw` 交换两者，并按结果选择是否需要换栈。
- `sstatus.SUM` 允许 S 态按页权限访问用户数据。复制代码进入时临时置位，退出时清零。即便 SUM 已置位，尚未建立映射的用户页仍可能在复制中触发缺页。
- **系统调用约定（`user/syscall_user.hpp` & `kernel/proc/syscall.hpp`）**：用户态把系统调用号放入 `a7`（如 `SYS_WRITE=1`, `SYS_EXIT=3`, `SYS_GETPID=5`, `SYS_FORK=6`, `SYS_WAIT=7`, `SYS_MMAP=8`, `SYS_MUNMAP=9`），本课 syscall3 封装使用 `a0..a2`，执行 `ecall`，内核将结果写回 `tf->regs[10]`（即 `a0`）。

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

```

恢复时使用刚才的内核帧作为加载基址。用户栈指针只能最后恢复。新进程通过同一段汇编完成首次进入。

```asm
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
3. 注册 `[USER_STACK_TOP - 64 KiB, USER_STACK_TOP)` 用户栈 VMA，仅预映射顶 2 页（8 KiB）；
4. `sched::spawn_user_task()` 在新任务内核栈顶伪造一个初始 `TrapFrame`（`regs[2] = user_sp`、`sepc = entry_pc`、`sstatus = SSTATUS_SPIE` 即 `SPP=0, SPIE=1`），把 `ctx.ra = &ret_from_fork_trampoline`、`ctx.sp = tf`。当调度器第一次选中它时，便通过 `ret_from_trap` + `sret` 无缝空降到用户态 `_start()`！

### 3.3 `vma.cpp`：`do_page_fault()` 的按需分页与 COW 写时复制

当用户程序访问 `mmap()` 出来的地址或写入 `fork()` 后的共享页时，硬件触发 `EXC_LOAD/STORE/INST_PAGE_FAULT`，`trap_dispatch()` 调用 `mm::do_page_fault(cur->mm, tf->stval, tf->scause)`：
- **先查账本**：`VmArea *vma = mm_find_vma(mm, page_va)`，若来自用户态的访问没有对应区间或写操作碰上只读 VMA，返回 `false` → `trap_dispatch()` 打印 `[sigsegv]` 并 `sched::exit_current(-11)` 杀死该进程。
- **匿名按需分页**：PTE 尚未有效时，当场 `buddy::alloc_page(true)` 分配 1 页清零物理页，`sv39::map_page()` 映射并 `sfence_vma_addr(page_va)`，`++mm->demand_faults` 后返回 `true`——`sret` 会自动重新执行刚才那条访存指令，对用户程序完全透明！
- **写时复制（COW）**：`fork_current_task()` 调用 `sv39::clone_user_cow()` 把父子可写页的 PTE 全部去掉 `PTE_W`、加上 `PTE_COW`（RSW bit 8），并给物理页 `buddy::get_page(pa)` 加引用计数。当任一方写入触发 Store Page Fault 时：
  ```cpp
  u32 refs = old_page->refcount.load(lib::MemoryOrder::Acquire);
  if (refs > 1) {
      // 多人共享：分配新物理页、整页 memcpy 拷贝、恢复 PTE_W、旧页 refcount--
      paddr_t new_pa = buddy::alloc_page(false);
      if (!new_pa) return false;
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

## 4. 用临时内核检查四个容易误判的现象

在本版教材仓库根目录执行 `python3 scripts/book_user.py`。每组都由独立的 `lesson-05` 副本构建，使用单核，实验结束后自动清理。单独运行可在命令末尾加表中的参数。

| 参数 | 先预测，再核对 |
| --- | --- |
| entry | 对照 ELF 程序头和每一页的实际字节。观察 513 字节写入分成 256、256、1，第二块复制时在 S 态发生读取缺页。 |
| boundary | 栈指针下移 8176 字节，恰好落在预映射下界。与下移 8192 字节相比，按需缺页从 3 次变为 2 次。 |
| family | 连续两次 fork 后，首页引用变为 3。两个孩子各复制一次，父进程原地升级。未触碰的第二页由三方各自在首次读取时分配。 |
| balanced | 在临时副本中把用户系统调用排除在陷入深度计数之外。比较三个用户任务退出后再来三次真实时钟中断的结果。 |
| regions | 对未激活的私有地址空间直接调用缺页处理函数。比较连续与分散访问、局部解除映射和 1344 个区间相减用例。 |

### 4.1 追踪两个返回地址

用户态 `ecall` 进入内核后，分发器先让外层 `sepc` 前进 4 字节，再处理请求。复制缓冲区时若遇到缺页，内层 `sepc` 指向内核的加载指令。补页成功后原地重试。观察 `pf0` 和 `pf1` 的 PC、SPP、SUM 和 PTE。用户态和内核态要查两份不同的 ELF。

### 4.2 退出码正常，时钟计费也正常，抢占仍可能失效

`exit_current` 不会返回。原标签的陷入计数在公共入口加一，在公共尾部减一。三个用户进程退出后，本核仍留下 3。重新启用定时器，初始线程从剩余两拍开始，三拍后原版记录 `left=0 need=1`，对照组为 `left=1 need=0`。该对照只检查一条计数路径，不能证明开放新的抢占点后所有临界区都能安全运行。

### 4.3 解除中间一页之后，还要查 VMA

原版清掉 PTE，却只删除起止完全相同的 VMA。三页中撤掉中间一页，后续读取仍能得到新零页。私有地址空间的修剪对照保留两端，移除中间的覆盖记录。位图检查覆盖集合，实际三页实验还检查左右两页的内容。

---

## 5. 与真实 Linux 6.x 内核源码对照

| 机制 | `minios` 实现 | Linux 6.x (RISC-V) 对应源码 | 忠实度与教学简化 |
| :--- | :--- | :--- | :--- |
| **U/S 陷入切栈** | `trap_entry.S` (`sscratch` ↔ `tp`) | `arch/riscv/kernel/entry.S` (`handle_exception`) | 对比交换前后的指针所指对象。Linux v6.6 中与当前任务关联，本课指向每核块。 |
| **ELF64 加载** | `proc::elf::load()` (`proc/elf.cpp`) | `fs/binfmt_elf.c` (`load_elf_binary`) | 校验头、`PT_LOAD` 映射与 `.bss` 补零同构；Linux 还支持动态链接器 `PT_INTERP` 与 `auxv` 辅助向量。 |
| **地址空间与 VMA** | `MmStruct` / `VmArea` (`mm/vma.cpp`) | `mm_struct` / `vm_area_struct` (`mm/mmap.c`) | 对照 Linux v6.6 的区间索引与本课的线性链表，检查解除部分映射时如何处理左右段。 |
| **缺页与 COW** | `mm::do_page_fault()` (`mm/vma.cpp`) | `mm/memory.c` (`handle_mm_fault`, `do_wp_page`) | 克隆成功时请求全核刷新，写保护缺页成功时只刷新本核受影响地址。 |
| **用户拷贝安全** | `copy_from_user()` + `UserAccessGuard(SUM)` | `arch/riscv/lib/uaccess.S` + 异常修复表 `__ex_table` | 比较访问窗口和异常恢复。本课无法解决的内核缺页会进入内核错误路径。 |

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

使用原标签程序，`make debug SMP=1` 启动后连接。第一个断点在系统调用分发处，第二个只在缺页处理入口停下。

```gdb
target remote :1234
break proc::syscall::dispatch
continue
print tf->regs[17]
print/x tf->sstatus
print/x tf->sepc
disable 1
break mm::do_page_fault
continue
print/x fault_va
print/x scause
print mm->demand_faults
print mm->cow_faults
```

入口处的计数尚未包含本次处理。继续运行并按故障地址、原因码和软件 COW 位区分按需分页与写保护。

### 思考题

1. 为什么一张已有根表的空地址空间第一次触碰匿名页会消耗三页？若相应末级页表已存在，答案会怎样变化？
2. 第二个孩子克隆时首页已经没有 W 位，为什么还能继承 COW 标志和相同的页框？
3. 同一张内核栈有两层陷入，与两个分别挂起在不同栈上的系统调用，在每核深度计数中能否区分？
