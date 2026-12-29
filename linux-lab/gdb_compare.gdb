# Topic E: GDB Breakpoint Presets for minios (RISC-V 64)
set pagination off
set print pretty on

# 1. Boot & Trap
b kmain
b trap_dispatch

# 2. Deep Memory Management (Swap / COW / HugePage / vmscan)
b mm::do_page_fault
b mm::vmscan::shrink_active_list
b mm::vmscan::shrink_inactive_list
b mm::sv39::split_huge_page

# 3. Scheduler (EEVDF) & Container
b tests::check_scheduler
b proc::container::run_container_demo

# 4. VFS RCU-walk & CoW FS
b fs::path_lookup
b fs::cowfs::create_snapshot

# 5. epoll / io_uring / eBPF
b io::uring_enter
b bpf::verify

echo \n[linux-lab] Loaded minios comparison breakpoints. Type 'c' to continue.\n
