# Topic E: Matching GDB Breakpoint Presets for Real Linux 6.x (RISC-V 64)
set pagination off
set print pretty on

# 1. Boot & Trap (matches kmain / trap_dispatch)
b start_kernel
b do_trap_load_fault

# 2. Deep Memory Management (matches do_page_fault / vmscan / split_huge_page)
b do_page_fault
b shrink_active_list
b shrink_inactive_list
b split_huge_page_to_list_to_order

# 3. Scheduler (EEVDF) & Container
b pick_eevdf
b copy_namespaces

# 4. VFS RCU-walk & Filesystems
b path_lookupat
b jbd2_journal_commit_transaction

# 5. epoll / io_uring / eBPF
b ep_poll
b __riscv_sys_io_uring_enter
b bpf_check

echo \n[linux-lab] Loaded Linux 6.x comparison breakpoints. Type 'c' to continue.\n
