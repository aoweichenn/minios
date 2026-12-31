#include <errno.h>
#include <fcntl.h>
#include <grp.h>
#include <pthread.h>
#include <sched.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <time.h>
#include <unistd.h>

#include <arpa/inet.h>
#include <netinet/in.h>
#include <sys/epoll.h>
#include <sys/ipc.h>
#include <sys/mman.h>
#include <sys/mount.h>
#include <sys/msg.h>
#include <sys/prctl.h>
#include <sys/resource.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/timerfd.h>
#include <sys/un.h>
#include <sys/wait.h>
#include <sys/xattr.h>

#include <linux-lab/fs.hpp>

extern "C" long lab_riscv_clone3(const void* args, uint64_t size);
asm(R"(
.text
.globl lab_riscv_clone3
.type lab_riscv_clone3,@function
lab_riscv_clone3:
    li a7, 435
    ecall
    bnez a0, 1f
    call lab_clone3_thread_child_main
1:
    ret
.size lab_riscv_clone3, .-lab_riscv_clone3
)");

extern "C" long lab_riscv_clone_vm_legacy(unsigned long flags, void* stack, int32_t (*fn)(void*), void* arg);
asm(R"(
.text
.globl lab_riscv_clone_vm_legacy
.type lab_riscv_clone_vm_legacy,@function
lab_riscv_clone_vm_legacy:
    mv t0, a2
    mv t1, a3
    li a2, 0
    li a3, 0
    li a4, 0
    li a7, 220
    ecall
    bnez a0, 1f
    mv a0, t1
    jalr ra, t0, 0
    li a0, 0
    li a7, 93
    ecall
1:
    ret
.size lab_riscv_clone_vm_legacy, .-lab_riscv_clone_vm_legacy
)");

extern "C" long lab_riscv_clone_vm_clone3(const void* args, uint64_t size, int32_t (*fn)(void*), void* arg);
asm(R"(
.text
.globl lab_riscv_clone_vm_clone3
.type lab_riscv_clone_vm_clone3,@function
lab_riscv_clone_vm_clone3:
    mv t0, a2
    mv t1, a3
    li a7, 435
    ecall
    bnez a0, 1f
    mv a0, t1
    jalr ra, t0, 0
    li a0, 0
    li a7, 93
    ecall
1:
    ret
.size lab_riscv_clone_vm_clone3, .-lab_riscv_clone_vm_clone3
)");

extern "C" long lab_riscv_ptrace_getpid();
extern "C" long lab_riscv_ptrace_stop_and_step(int32_t tgid, int32_t tid);
extern "C" void lab_riscv_ptrace_step_site();
extern "C" void lab_riscv_ptrace_branch_target();
asm(R"(
.text
.globl lab_riscv_ptrace_getpid
.type lab_riscv_ptrace_getpid,@function
lab_riscv_ptrace_getpid:
    li a0, 0x111
    li a1, 0x222
    li a2, 0x333
    li a3, 0x444
    li a4, 0x555
    li a5, 0x666
    li a7, 172
    ecall
    ret
.size lab_riscv_ptrace_getpid, .-lab_riscv_ptrace_getpid

.globl lab_riscv_ptrace_stop_and_step
.type lab_riscv_ptrace_stop_and_step,@function
lab_riscv_ptrace_stop_and_step:
    mv t0, a0
    mv t1, a1
    li a7, 131
    mv a0, t0
    mv a1, t1
    li a2, 19
    ecall
.globl lab_riscv_ptrace_step_site
.type lab_riscv_ptrace_step_site,@function
lab_riscv_ptrace_step_site:
    addi a0, zero, 3
    addi a1, zero, 4
    bne a0, a1, lab_riscv_ptrace_branch_target
    addi a0, zero, 99
.globl lab_riscv_ptrace_branch_target
.type lab_riscv_ptrace_branch_target,@function
lab_riscv_ptrace_branch_target:
    addi a0, zero, 7
    ret
.size lab_riscv_ptrace_step_site, .-lab_riscv_ptrace_step_site
)");

namespace fs_tests {
namespace {
constexpr int32_t MINIOS_LAB_FS_PROC_GET_AUXV_REQUEST = 0x41555856;
constexpr int32_t MINIOS_LAB_FS_PROC_SET_VMA_REQUEST = 0x53564D41;
constexpr uint64_t MINIOS_LAB_FS_PROC_SET_VMA_ANON_NAME = 0;
constexpr char MINIOS_LAB_FS_PROC_VMA_NAME[] = "minios-map";
constexpr char MINIOS_LAB_FS_PROC_VMA_TAG[] = "[anon:minios-map]";
constexpr char MINIOS_LAB_FS_PROC_VMA_BAD_NAME[] = "bad[name]";
bool running_minios();
constexpr size_t MINIOS_LAB_FS_PROC_VMA_MAX_NAME = 80;
constexpr size_t MINIOS_LAB_FS_PROC_MAP_PAGE_BYTES = 4096;
constexpr uint16_t MINIOS_LAB_FS_SECCOMP_LD_IMM = 0x00;
constexpr uint16_t MINIOS_LAB_FS_SECCOMP_LDX_IMM = 0x01;
constexpr uint16_t MINIOS_LAB_FS_SECCOMP_ST = 0x02;
constexpr uint16_t MINIOS_LAB_FS_SECCOMP_LD_W_ABS = 0x20;
constexpr uint16_t MINIOS_LAB_FS_SECCOMP_LD_MEM = 0x60;
constexpr uint16_t MINIOS_LAB_FS_SECCOMP_ALU_DIV_K = 0x34;
constexpr uint16_t MINIOS_LAB_FS_SECCOMP_ALU_MOD_K = 0x94;
constexpr uint16_t MINIOS_LAB_FS_SECCOMP_ALU_XOR_X = 0xAC;
constexpr uint16_t MINIOS_LAB_FS_SECCOMP_JMP_JEQ_K = 0x15;
constexpr uint16_t MINIOS_LAB_FS_SECCOMP_RET_K = 0x06;
constexpr uint32_t MINIOS_LAB_FS_SECCOMP_RET_KILL_THREAD = 0x00000000U;
constexpr uint32_t MINIOS_LAB_FS_SECCOMP_RET_KILL_PROCESS = 0x80000000U;
constexpr uint32_t MINIOS_LAB_FS_SECCOMP_RET_TRAP = 0x00030000U;
constexpr uint32_t MINIOS_LAB_FS_SECCOMP_TRAP_SI_CODE = 1U;
constexpr uint32_t MINIOS_LAB_FS_SECCOMP_RET_ERRNO = 0x00050000U;
constexpr uint32_t MINIOS_LAB_FS_SECCOMP_RET_USER_NOTIF = 0x7FC00000U;
constexpr uint32_t MINIOS_LAB_FS_SECCOMP_RET_TRACE = 0x7FF00000U;
constexpr uint32_t MINIOS_LAB_FS_SECCOMP_SYSCALL_PTRACE = 117U;
constexpr uint32_t MINIOS_LAB_FS_SECCOMP_PTRACE_TRACEME = 0U;
constexpr uint32_t MINIOS_LAB_FS_SECCOMP_PTRACE_CONT = 7U;
constexpr uint32_t MINIOS_LAB_FS_SECCOMP_PTRACE_SETOPTIONS = 0x4200U;
constexpr uint32_t MINIOS_LAB_FS_SECCOMP_PTRACE_GETEVENTMSG = 0x4201U;
constexpr uint32_t MINIOS_LAB_FS_SECCOMP_PTRACE_GETREGSET = 0x4204U;
constexpr uint32_t MINIOS_LAB_FS_SECCOMP_PTRACE_SETREGSET = 0x4205U;
constexpr uint32_t MINIOS_LAB_FS_SECCOMP_PTRACE_O_TRACESECCOMP = 0x80U;
constexpr uint32_t MINIOS_LAB_FS_SECCOMP_PTRACE_EVENT_SECCOMP = 7U;
constexpr uint32_t MINIOS_LAB_FS_SECCOMP_PTRACE_NT_PRSTATUS = 1U;
constexpr uint32_t MINIOS_LAB_FS_SECCOMP_PTRACE_TRACE_DATA = 0x1234U;
constexpr uint64_t MINIOS_LAB_FS_SECCOMP_PTRACE_SPOOF_VALUE = 0x5A5AULL;
constexpr uint32_t MINIOS_LAB_FS_SECCOMP_PTRACE_NUMBER_REGISTER = 17U;
constexpr uint32_t MINIOS_LAB_FS_SECCOMP_PTRACE_RETURN_REGISTER = 10U;
constexpr uint32_t MINIOS_LAB_FS_PTRACE_PEEKDATA_REQUEST = 2U;
constexpr uint32_t MINIOS_LAB_FS_PTRACE_POKEDATA_REQUEST = 5U;
constexpr uint32_t MINIOS_LAB_FS_PTRACE_KILL_REQUEST = 8U;
constexpr uint32_t MINIOS_LAB_FS_PTRACE_SINGLESTEP_REQUEST = 9U;
constexpr uint32_t MINIOS_LAB_FS_PTRACE_ATTACH_REQUEST = 16U;
constexpr uint32_t MINIOS_LAB_FS_PTRACE_DETACH_REQUEST = 17U;
constexpr uint32_t MINIOS_LAB_FS_PTRACE_SYSCALL_REQUEST = 24U;
constexpr uint32_t MINIOS_LAB_FS_PTRACE_SEIZE_REQUEST = 0x4206U;
constexpr uint32_t MINIOS_LAB_FS_PTRACE_INTERRUPT_REQUEST = 0x4207U;
constexpr uint32_t MINIOS_LAB_FS_PTRACE_LISTEN_REQUEST = 0x4208U;
constexpr uint32_t MINIOS_LAB_FS_PTRACE_GETSIGINFO_REQUEST = 0x4202U;
constexpr uint32_t MINIOS_LAB_FS_PTRACE_SETSIGINFO_REQUEST = 0x4203U;
constexpr uint32_t MINIOS_LAB_FS_PTRACE_PEEKSIGINFO_REQUEST = 0x4209U;
constexpr uint32_t MINIOS_LAB_FS_PTRACE_GETSIGMASK_REQUEST = 0x420AU;
constexpr uint32_t MINIOS_LAB_FS_PTRACE_SETSIGMASK_REQUEST = 0x420BU;
constexpr uint32_t MINIOS_LAB_FS_PTRACE_SECCOMP_GET_FILTER_REQUEST = 0x420CU;
constexpr uint32_t MINIOS_LAB_FS_PTRACE_SECCOMP_GET_METADATA_REQUEST = 0x420DU;
constexpr uint32_t MINIOS_LAB_FS_PTRACE_GET_SYSCALL_INFO_REQUEST = 0x420EU;
constexpr uint64_t MINIOS_LAB_FS_CLONE_PARENT_FLAG = 0x00008000ULL;
constexpr uint64_t MINIOS_LAB_FS_CLONE_PTRACE_FLAG = 0x00002000ULL;
constexpr uint64_t MINIOS_LAB_FS_CLONE_VFORK_FLAG = 0x00004000ULL;
constexpr uint64_t MINIOS_LAB_FS_CLONE_UNTRACED_FLAG = 0x00800000ULL;
constexpr uint64_t MINIOS_LAB_FS_CLONE3_ARGS_BYTES = 88;
struct LabCloneArgs {
    uint64_t flags;
    uint64_t pidfd;
    uint64_t child_tid;
    uint64_t parent_tid;
    uint64_t exit_signal;
    uint64_t stack;
    uint64_t stack_size;
    uint64_t tls;
    uint64_t set_tid;
    uint64_t set_tid_size;
    uint64_t cgroup;
};
static_assert(sizeof(LabCloneArgs) == MINIOS_LAB_FS_CLONE3_ARGS_BYTES);
constexpr uint8_t MINIOS_LAB_FS_PTRACE_SYSCALL_INFO_NONE = 0;
constexpr uint8_t MINIOS_LAB_FS_PTRACE_SYSCALL_INFO_ENTRY = 1;
constexpr uint8_t MINIOS_LAB_FS_PTRACE_SYSCALL_INFO_EXIT = 2;
constexpr uint8_t MINIOS_LAB_FS_PTRACE_SYSCALL_INFO_SECCOMP = 3;
constexpr uint32_t MINIOS_LAB_FS_PTRACE_SYSCALL_INFO_BYTES = 88;
constexpr uint32_t MINIOS_LAB_FS_PTRACE_SYSCALL_INFO_NONE_BYTES = 24;
constexpr uint32_t MINIOS_LAB_FS_PTRACE_SYSCALL_INFO_ENTRY_BYTES = 80;
constexpr uint32_t MINIOS_LAB_FS_PTRACE_SYSCALL_INFO_EXIT_BYTES = 33;
constexpr uint32_t MINIOS_LAB_FS_PTRACE_SYSCALL_INFO_SECCOMP_BYTES = 84;
constexpr uint64_t MINIOS_LAB_FS_PTRACE_SYSCALL_INFO_ARG0 = 0x111ULL;
constexpr uint64_t MINIOS_LAB_FS_PTRACE_SYSCALL_INFO_ARG1 = 0x222ULL;
constexpr uint64_t MINIOS_LAB_FS_PTRACE_SYSCALL_INFO_ARG2 = 0x333ULL;
constexpr uint64_t MINIOS_LAB_FS_PTRACE_SYSCALL_INFO_ARG3 = 0x444ULL;
constexpr uint64_t MINIOS_LAB_FS_PTRACE_SYSCALL_INFO_ARG4 = 0x555ULL;
constexpr uint64_t MINIOS_LAB_FS_PTRACE_SYSCALL_INFO_ARG5 = 0x666ULL;
constexpr uint8_t MINIOS_LAB_FS_PTRACE_SYSCALL_INFO_SENTINEL = 0xA5U;
constexpr uint64_t MINIOS_LAB_FS_PTRACE_SECCOMP_METADATA_SENTINEL = 0x7777ULL;
constexpr uint32_t MINIOS_LAB_FS_PTRACE_PEEKSIGINFO_SHARED = 1U;
constexpr uint32_t MINIOS_LAB_FS_PTRACE_SIGSET_BYTES = 8U;
constexpr uint32_t MINIOS_LAB_FS_PTRACE_SIGSET_WRONG_BYTES = 16U;
constexpr uint64_t MINIOS_LAB_FS_PTRACE_SIGSET_USR1 = 1ULL << (SIGUSR1 - 1);
constexpr uint64_t MINIOS_LAB_FS_PTRACE_SIGSET_USR2 = 1ULL << (SIGUSR2 - 1);
constexpr uint64_t MINIOS_LAB_FS_PTRACE_SIGSET_KILL = 1ULL << (SIGKILL - 1);
constexpr uint64_t MINIOS_LAB_FS_PTRACE_SIGSET_STOP = 1ULL << (SIGSTOP - 1);
constexpr int32_t MINIOS_LAB_FS_PTRACE_SIGINFO_ERRNO = 7;
constexpr int32_t MINIOS_LAB_FS_PTRACE_SIGINFO_FAKE_PID = 123;
constexpr int32_t MINIOS_LAB_FS_PTRACE_SIGINFO_FAKE_UID = 456;
constexpr uint64_t MINIOS_LAB_FS_PTRACE_SIGINFO_VALUE = 0x1234ULL;
constexpr uint64_t MINIOS_LAB_FS_PTRACE_PEEK_VALUE = 0x2222ULL;
constexpr uint32_t MINIOS_LAB_FS_PTRACE_O_TRACESYSGOOD = 1U;
constexpr uint32_t MINIOS_LAB_FS_PTRACE_EVENT_STOP = 128U;
constexpr uint32_t MINIOS_LAB_FS_PTRACE_SYSCALL_STOP_SIGNAL = 0x85U;
constexpr uint32_t MINIOS_LAB_FS_PTRACE_SINGLESTEP_NEXT_PC_OFFSET = 2U;
constexpr int32_t MINIOS_LAB_FS_PTRACE_ATTACH_EXIT_CODE = 9;
constexpr int32_t MINIOS_LAB_FS_PTRACE_SEIZE_EXIT_CODE = 10;
constexpr int32_t MINIOS_LAB_FS_PTRACE_SIGNAL_EXIT_CODE = 55;
constexpr int32_t MINIOS_LAB_FS_PTRACE_DETACH_SIGNAL_EXIT_CODE = 77;
constexpr int32_t MINIOS_LAB_FS_PTRACE_PEEK_EXIT_CODE = 42;
constexpr int32_t MINIOS_LAB_FS_PTRACE_SINGLESTEP_EXIT_CODE = 7;
constexpr uint32_t MINIOS_LAB_FS_PTRACE_SINGLESTEP_A0_VALUE = 3U;
constexpr uint32_t MINIOS_LAB_FS_PTRACE_SINGLESTEP_A1_VALUE = 4U;
constexpr uint32_t MINIOS_LAB_FS_PTRACE_SINGLESTEP_BRANCH_VALUE = 7U;
constexpr int32_t MINIOS_LAB_FS_PTRACE_WORKER_EXIT_CODE = 0;
constexpr uint64_t MINIOS_LAB_FS_PTRACE_SHARED_INITIAL = 0x1122334455667788ULL;
constexpr uint64_t MINIOS_LAB_FS_PTRACE_SHARED_POKED = 0x8877665544332211ULL;
constexpr uint32_t MINIOS_LAB_FS_PTRACE_MAX_SYSCALL_STOPS = 200U;
constexpr uint32_t MINIOS_LAB_FS_PTRACE_PEEKUSER_REQUEST = 3U;
constexpr uint32_t MINIOS_LAB_FS_PTRACE_POKEUSER_REQUEST = 6U;
constexpr uint32_t MINIOS_LAB_FS_PTRACE_GETFPREGS_REQUEST = 14U;
constexpr uint32_t MINIOS_LAB_FS_PTRACE_SETFPREGS_REQUEST = 15U;
constexpr uint32_t MINIOS_LAB_FS_PTRACE_O_TRACEFORK = 1U << 1;
constexpr uint32_t MINIOS_LAB_FS_PTRACE_O_TRACEVFORK = 1U << 2;
constexpr uint32_t MINIOS_LAB_FS_PTRACE_O_TRACECLONE = 1U << 3;
constexpr uint32_t MINIOS_LAB_FS_PTRACE_O_TRACEEXEC = 1U << 4;
constexpr uint32_t MINIOS_LAB_FS_PTRACE_O_TRACEVFORKDONE = 1U << 5;
constexpr uint32_t MINIOS_LAB_FS_PTRACE_O_TRACEEXIT = 1U << 6;
constexpr uint32_t MINIOS_LAB_FS_PTRACE_O_EXITKILL = 1U << 20;
constexpr uint32_t MINIOS_LAB_FS_PTRACE_O_SUSPEND_SECCOMP = 1U << 21;
constexpr uint32_t MINIOS_LAB_FS_PTRACE_EVENT_FORK = 1U;
constexpr uint32_t MINIOS_LAB_FS_PTRACE_EVENT_VFORK = 2U;
constexpr uint32_t MINIOS_LAB_FS_PTRACE_EVENT_CLONE = 3U;
constexpr uint32_t MINIOS_LAB_FS_PTRACE_EVENT_EXEC = 4U;
constexpr uint32_t MINIOS_LAB_FS_PTRACE_EVENT_VFORK_DONE = 5U;
constexpr uint32_t MINIOS_LAB_FS_PTRACE_EVENT_EXIT = 6U;
constexpr uint32_t MINIOS_LAB_FS_PTRACE_NT_PRFPREG = 2U;
constexpr uint32_t MINIOS_LAB_FS_PTRACE_REGISTER_COUNT = 32U;
constexpr uint32_t MINIOS_LAB_FS_PTRACE_FP_REGISTER_COUNT = 32U;
constexpr uint32_t MINIOS_LAB_FS_PTRACE_FPREGSET_BYTES = 264U;
constexpr uint32_t MINIOS_LAB_FS_PTRACE_FPREGSET_PARTIAL_BYTES = 8U;
constexpr uint32_t MINIOS_LAB_FS_PTRACE_FPREGSET_TRUNCATE_BYTES = 512U;
constexpr uint32_t MINIOS_LAB_FS_PTRACE_FPREGSET_F_REGISTER_BYTES = 256U;
constexpr uint32_t MINIOS_LAB_FS_PTRACE_FPREGSET_BAD_BYTES = 4U;
constexpr uint32_t MINIOS_LAB_FS_PTRACE_FPREGSET_UNALIGNED_BYTES = 260U;
constexpr uint32_t MINIOS_LAB_FS_PTRACE_REGISTER_PARTIAL_BYTES = 16U;
constexpr uint32_t MINIOS_LAB_FS_PTRACE_UNKNOWN_NOTE = 99U;
constexpr uint64_t MINIOS_LAB_FS_PTRACE_FP_PATTERN_BASE = 0x1000ULL;
constexpr uint32_t MINIOS_LAB_FS_PTRACE_FP_FCSR = 0x15U;
constexpr uint32_t MINIOS_LAB_FS_PTRACE_FP_FCSR_UPDATED = 0x1FU;
constexpr uint64_t MINIOS_LAB_FS_PTRACE_FP_F0_UPDATED = 0xDEADBEEFCAFEF00DULL;
constexpr int32_t MINIOS_LAB_FS_PTRACE_EVENT_CHILD_EXIT_CODE = 7;
constexpr int32_t MINIOS_LAB_FS_PTRACE_EVENT_SEIZE_CHILD_EXIT_CODE = 3;
constexpr uint64_t MINIOS_LAB_FS_PTRACE_EVENT_CHILD_EXIT_MESSAGE = 0x700ULL;
constexpr uint64_t MINIOS_LAB_FS_PTRACE_EVENT_SEIZE_EXIT_MESSAGE = 0x300ULL;
constexpr uint32_t MINIOS_LAB_FS_PTRACE_EVENT_MAX_WAITS = 24U;
constexpr uint32_t MINIOS_LAB_FS_SECCOMP_RET_LOG = 0x7FFC0000U;
constexpr uint32_t MINIOS_LAB_FS_SECCOMP_RET_ALLOW = 0x7FFF0000U;
constexpr uint32_t MINIOS_LAB_FS_SECCOMP_AUDIT_ARCH_RISCV64 = 0xC00000F3U;
constexpr uint32_t MINIOS_LAB_FS_SECCOMP_ARCH_DATA_OFFSET = 4;
constexpr uint32_t MINIOS_LAB_FS_SECCOMP_NR_DATA_OFFSET = 0;
constexpr uint32_t MINIOS_LAB_FS_SECCOMP_RET_INVALID = 0x12340000U;
constexpr uint32_t MINIOS_LAB_FS_SECCOMP_SYSCALL_CLOSE = 57;
constexpr uint32_t MINIOS_LAB_FS_SECCOMP_SYSCALL_GETPID = 172;
constexpr uint32_t MINIOS_LAB_FS_SECCOMP_SYSCALL_GETPPID = 173;
constexpr uint32_t MINIOS_LAB_FS_SECCOMP_SYSCALL_GETTID = 178;
constexpr uint32_t MINIOS_LAB_FS_SECCOMP_LOG_ERRNO_DATA = 77U;
constexpr char MINIOS_LAB_FS_SECCOMP_ACTIONS_AVAIL_TEXT[] =
    "kill_process kill_thread trap errno user_notif trace log allow\n";
constexpr char MINIOS_LAB_FS_SECCOMP_ACTIONS_LOGGED_DEFAULT[] =
    "kill_process kill_thread trap errno user_notif trace log\n";
constexpr char MINIOS_LAB_FS_SECCOMP_ACTIONS_LOGGED_SUBSET[] = "errno log\n";
constexpr long MINIOS_LAB_FS_SECCOMP_SYSCALL_NUMBER = 277;
constexpr uint32_t MINIOS_LAB_FS_SECCOMP_OP_STRICT = 0;
constexpr uint32_t MINIOS_LAB_FS_SECCOMP_OP_FILTER = 1;
constexpr uint32_t MINIOS_LAB_FS_SECCOMP_OP_GET_ACTION_AVAIL = 2;
constexpr uint32_t MINIOS_LAB_FS_SECCOMP_OP_GET_NOTIF_SIZES = 3;
constexpr uint32_t MINIOS_LAB_FS_SECCOMP_OP_UNKNOWN = 0xF0;
constexpr uint32_t MINIOS_LAB_FS_SECCOMP_FILTER_UNKNOWN_FLAG = 0x80;
constexpr uint32_t MINIOS_LAB_FS_SECCOMP_FILTER_FLAG_TSYNC = 1U;
constexpr uint32_t MINIOS_LAB_FS_SECCOMP_FILTER_FLAG_LOG = 2U;
constexpr uint32_t MINIOS_LAB_FS_SECCOMP_FILTER_FLAG_SPEC_ALLOW = 4U;
constexpr uint32_t MINIOS_LAB_FS_SECCOMP_FILTER_FLAG_NEW_LISTENER = 8U;
constexpr uint32_t MINIOS_LAB_FS_SECCOMP_FILTER_FLAG_TSYNC_ESRCH = 16U;
constexpr uint32_t MINIOS_LAB_FS_SECCOMP_FILTER_FLAG_WAIT_KILLABLE_RECV = 32U;
constexpr uint32_t MINIOS_LAB_FS_SECCOMP_FILTER_FLAG_RESTART_BEFORE_RECV = 64U;
constexpr uint32_t MINIOS_LAB_FS_SECCOMP_USER_NOTIF_FLAG_CONTINUE = 1U;
constexpr uint32_t MINIOS_LAB_FS_SECCOMP_USER_NOTIF_FD_SYNC_WAKE_UP = 1U;
constexpr uint32_t MINIOS_LAB_FS_SECCOMP_IOCTL_NOTIF_RECV = 0xC0502100U;
constexpr uint32_t MINIOS_LAB_FS_SECCOMP_IOCTL_NOTIF_SEND = 0xC0182101U;
constexpr uint32_t MINIOS_LAB_FS_SECCOMP_IOCTL_NOTIF_ID_VALID = 0x40082102U;
constexpr uint32_t MINIOS_LAB_FS_SECCOMP_IOCTL_NOTIF_ADDFD = 0x40182103U;
constexpr uint32_t MINIOS_LAB_FS_SECCOMP_IOCTL_NOTIF_SET_FLAGS = 0x40082104U;
constexpr uint32_t MINIOS_LAB_FS_SECCOMP_ADDFD_FLAG_SETFD = 1U;
constexpr uint32_t MINIOS_LAB_FS_SECCOMP_ADDFD_FLAG_SEND = 2U;
constexpr uint32_t MINIOS_LAB_FS_SECCOMP_ADDFD_O_CLOEXEC = 0x80000U;
constexpr uint32_t MINIOS_LAB_FS_SECCOMP_ADDFD_BAD_FLAG = 4U;
constexpr uint32_t MINIOS_LAB_FS_SECCOMP_ADDFD_BAD_FD_FLAG = 0x1000U;
constexpr uint32_t MINIOS_LAB_FS_SECCOMP_ADDFD_FIXED_FD = 23U;
constexpr uint32_t MINIOS_LAB_FS_SECCOMP_ADDFD_TOO_LARGE_FD = 2000000U;
constexpr char MINIOS_LAB_FS_SECCOMP_ADDFD_PATH[] = "/tmp/abi/seccomp-addfd";
constexpr char MINIOS_LAB_FS_SECCOMP_ADDFD_TEXT[] = "seccomp-addfd-data";
constexpr uint32_t MINIOS_LAB_FS_SECCOMP_IOCTL_NOTIF_BAD_FLAGS = 2U;
constexpr uint32_t MINIOS_LAB_FS_SECCOMP_IOCTL_NOTIF_INVALID_SEND_FLAG = 0x40U;
constexpr uint32_t MINIOS_LAB_FS_SECCOMP_NOTIFY_GETTID_ARG = 0x1111U;
constexpr uint32_t MINIOS_LAB_FS_SECCOMP_NOTIFY_CONTINUE_ARG = 0x2222U;
constexpr uint32_t MINIOS_LAB_FS_SECCOMP_NOTIFY_RESTART_ARG = 0x3333U;
constexpr int64_t MINIOS_LAB_FS_SECCOMP_NOTIFY_VALUE = 0x12345678LL;
constexpr int64_t MINIOS_LAB_FS_SECCOMP_NOTIFY_ERROR_VALUE = 0x4321LL;
constexpr int32_t MINIOS_LAB_FS_SECCOMP_NOTIFY_BLOCK_NS = 20000000;
constexpr int32_t MINIOS_LAB_FS_SECCOMP_NOTIFY_RESTART_REPEATS = 2;
constexpr size_t MINIOS_LAB_FS_SECCOMP_NOTIFY_RESTART_PAGE_BYTES = 4096;
constexpr int32_t MINIOS_LAB_FS_SECCOMP_MODE_STRICT = 1;
constexpr int32_t MINIOS_LAB_FS_SECCOMP_MODE_FILTER = 2;
constexpr uint16_t MINIOS_LAB_FS_SECCOMP_NOTIF_BYTES = 80;
constexpr uint16_t MINIOS_LAB_FS_SECCOMP_NOTIF_RESP_BYTES = 24;
constexpr uint16_t MINIOS_LAB_FS_SECCOMP_DATA_BYTES = 64;
constexpr uint32_t MINIOS_LAB_FS_SECCOMP_UNPRIVILEGED_ID = 1000;
struct LabSockFilter {
    uint16_t code;
    uint8_t jt;
    uint8_t jf;
    uint32_t k;
};
struct LabSockFprog {
    uint16_t len;
    uint16_t padding[3];
    LabSockFilter* filter;
};
struct LabSeccompData {
    int32_t nr;
    uint32_t arch;
    uint64_t instruction_pointer;
    uint64_t args[6];
};
struct LabSeccompNotif {
    uint64_t id;
    uint32_t pid;
    uint32_t flags;
    LabSeccompData data;
};
struct LabSeccompNotifResp {
    uint64_t id;
    int64_t val;
    int32_t error;
    uint32_t flags;
};
struct LabSeccompNotifSizes {
    uint16_t seccomp_notif;
    uint16_t seccomp_notif_resp;
    uint16_t seccomp_data;
};
struct LabSeccompNotifAddFd {
    uint64_t id;
    uint32_t flags;
    uint32_t srcfd;
    uint32_t newfd;
    uint32_t newfd_flags;
};
struct LabPtraceIovec {
    uint64_t base;
    uint64_t length;
};
struct LabPtracePeeksiginfoArgs {
    uint64_t off;
    uint32_t flags;
    int32_t nr;
};
struct LabPtraceSeccompMetadata {
    uint64_t filter_off;
    uint64_t flags;
};
struct LabPtraceSyscallInfoEntry {
    uint64_t nr;
    uint64_t args[6];
};
struct LabPtraceSyscallInfoExit {
    int64_t rval;
    uint8_t is_error;
};
struct LabPtraceSyscallInfoSeccomp {
    uint64_t nr;
    uint64_t args[6];
    uint32_t ret_data;
};
struct LabPtraceSyscallInfo {
    uint8_t op;
    uint8_t padding[3];
    uint32_t arch;
    uint64_t instruction_pointer;
    uint64_t stack_pointer;
    union {
        LabPtraceSyscallInfoEntry entry;
        LabPtraceSyscallInfoExit exit;
        LabPtraceSyscallInfoSeccomp seccomp;
    };
};
static_assert(sizeof(LabSockFilter) == 8);
static_assert(sizeof(LabSockFprog) == 16);
static_assert(sizeof(LabSeccompData) == 64);
static_assert(sizeof(LabSeccompNotif) == 80);
static_assert(sizeof(LabSeccompNotifResp) == 24);
static_assert(sizeof(LabSeccompNotifSizes) == 6);
static_assert(sizeof(LabSeccompNotifAddFd) == 24);
static_assert(sizeof(LabPtracePeeksiginfoArgs) == 16);
static_assert(sizeof(LabPtraceSeccompMetadata) == 16);
static_assert(sizeof(LabPtraceSyscallInfo) == MINIOS_LAB_FS_PTRACE_SYSCALL_INFO_BYTES);
struct LabPtraceFpstate {
    uint64_t f[MINIOS_LAB_FS_PTRACE_FP_REGISTER_COUNT];
    uint32_t fcsr;
    uint32_t padding;
};
static_assert(sizeof(LabPtraceFpstate) == MINIOS_LAB_FS_PTRACE_FPREGSET_BYTES);

bool waited_child_ok(pid_t child) {
    int32_t status = 0;
    if (waitpid(child, &status, 0) != child) {
        return false;
    }
    if (!WIFEXITED(status)) {
        return false;
    }
    return WEXITSTATUS(status) == 0;
}

int32_t report(const char* line) {
    const auto size = strlen(line);
    const auto n = write(STDOUT_FILENO, line, size);
    return n == static_cast<ssize_t>(size) ? 0 : 99;
}

void wait_monotonic_ns(int64_t duration_ns) {
    timespec start{};
    clock_gettime(CLOCK_MONOTONIC, &start);
    for (;;) {
        timespec now{};
        clock_gettime(CLOCK_MONOTONIC, &now);
        const auto elapsed = static_cast<int64_t>(now.tv_sec - start.tv_sec) * 1000000000LL +
                             static_cast<int64_t>(now.tv_nsec - start.tv_nsec);
        if (elapsed >= duration_ns) {
            return;
        }
        sched_yield();
    }
}

bool write_text(int fd, const char* text) {
    const auto length = strlen(text);
    const auto written = write(fd, text, length);
    return written == static_cast<ssize_t>(length);
}

bool read_text(int fd, const char* expected) {
    char buffer[64]{};
    const auto length = strlen(expected);
    const auto got = read(fd, buffer, length);
    return got == static_cast<ssize_t>(length) && memcmp(buffer, expected, length) == 0;
}

bool write_text_to_path(const char* path, const char* text) {
    const auto fd = open(path, O_WRONLY);
    if (fd < 0) {
        return false;
    }
    const auto length = strlen(text);
    const auto written = write(fd, text, length);
    close(fd);
    return written == static_cast<ssize_t>(length);
}

bool write_text_to_path_errno(const char* path, const char* text, int wanted_errno) {
    const auto fd = open(path, O_WRONLY);
    if (fd < 0) {
        return false;
    }
    const auto length = strlen(text);
    const auto written = write(fd, text, length);
    const auto error = errno;
    close(fd);
    return written == -1 && error == wanted_errno;
}

int32_t paths() {
    constexpr char MINIOS_LAB_FS_PATHS_DIR[] = "/tmp/abi/fs-paths";
    const auto made = mkdir(MINIOS_LAB_FS_PATHS_DIR, 0777);
    if (made && errno != EEXIST) {
        return 1;
    }
    if (chdir(MINIOS_LAB_FS_PATHS_DIR) != 0) {
        return 2;
    }
    char cwd[128]{};
    if (!getcwd(cwd, sizeof(cwd)) || strcmp(cwd, MINIOS_LAB_FS_PATHS_DIR) != 0) {
        return 3;
    }
    char small[4]{};
    if (getcwd(small, sizeof(small)) || errno != ERANGE) {
        return 4;
    }
    auto fd = open("alpha", O_CREAT | O_RDWR | O_TRUNC, 0600);
    if (fd < 0 || !write_text(fd, "alpha")) {
        return 5;
    }
    close(fd);
    fd = open("./alpha", O_RDONLY);
    if (fd < 0 || !read_text(fd, "alpha")) {
        return 6;
    }
    close(fd);
    if (mkdir("sub", 0755) != 0) {
        return 7;
    }
    const auto dirfd = open(".", O_RDONLY | O_DIRECTORY);
    if (dirfd < 0) {
        return 8;
    }
    fd = openat(dirfd, "sub/beta", O_CREAT | O_RDWR | O_TRUNC, 0640);
    if (fd < 0 || !write_text(fd, "beta")) {
        return 9;
    }
    close(fd);
    fd = open("../fs-paths/alpha", O_RDONLY);
    if (fd < 0 || !read_text(fd, "alpha")) {
        return 10;
    }
    close(fd);
    const auto subfd = openat(dirfd, "sub", O_RDONLY | O_DIRECTORY);
    if (subfd < 0 || fchdir(subfd) != 0) {
        return 11;
    }
    if (!getcwd(cwd, sizeof(cwd)) || strcmp(cwd, "/tmp/abi/fs-paths/sub") != 0) {
        return 12;
    }
    fd = open("gamma", O_CREAT | O_WRONLY | O_TRUNC, 0600);
    if (fd < 0 || !write_text(fd, "gamma")) {
        return 13;
    }
    close(fd);
    if (rename("gamma", "delta") != 0) {
        return 14;
    }
    if (open("gamma", O_RDONLY) != -1 || errno != ENOENT) {
        return 15;
    }
    fd = open("delta", O_RDONLY);
    if (fd < 0 || !read_text(fd, "gamma")) {
        return 16;
    }
    close(fd);
    if (unlinkat(AT_FDCWD, "delta", 0) != 0) {
        return 17;
    }
    if (fchdir(dirfd) != 0 || chdir("/") != 0) {
        return 18;
    }
    close(subfd);
    close(dirfd);
    if (unlinkat(AT_FDCWD, "/tmp/abi/fs-paths/sub/beta", 0) != 0) {
        return 19;
    }
    if (unlinkat(AT_FDCWD, "/tmp/abi/fs-paths/sub", AT_REMOVEDIR) != 0) {
        return 20;
    }
    if (unlink("/tmp/abi/fs-paths/alpha") != 0) {
        return 21;
    }
    if (unlinkat(AT_FDCWD, MINIOS_LAB_FS_PATHS_DIR, AT_REMOVEDIR) != 0) {
        return 22;
    }
    return report("paths-ok\n");
}

int32_t symlinks() {
    constexpr char MINIOS_LAB_FS_LINKS_DIR[] = "/tmp/abi/fs-links";
    const auto made = mkdir(MINIOS_LAB_FS_LINKS_DIR, 0755);
    if (made && errno != EEXIST) {
        return 1;
    }
    if (chdir(MINIOS_LAB_FS_LINKS_DIR) != 0) {
        return 2;
    }
    auto fd = open("target", O_CREAT | O_RDWR | O_TRUNC, 0644);
    if (fd < 0 || !write_text(fd, "payload")) {
        return 3;
    }
    close(fd);
    if (symlink("target", "link") != 0) {
        return 4;
    }
    char target[128]{};
    const auto length = readlink("link", target, sizeof(target));
    if (length != 6 || memcmp(target, "target", 6) != 0) {
        return 5;
    }
    char partial[3]{};
    if (readlink("link", partial, sizeof(partial)) != 3 || memcmp(partial, "tar", 3) != 0) {
        return 6;
    }
    struct stat info{};
    if (lstat("link", &info) != 0) {
        return 7;
    }
    if (!S_ISLNK(info.st_mode) || info.st_size != 6) {
        return 7;
    }
    if (stat("link", &info) != 0) {
        return 8;
    }
    if (!S_ISREG(info.st_mode) || info.st_size != 7) {
        return 8;
    }
    fd = open("link", O_RDONLY);
    if (fd < 0 || !read_text(fd, "payload")) {
        return 9;
    }
    close(fd);
    if (mkdir("dir", 0755) != 0) {
        return 10;
    }
    fd = open("dir/file", O_CREAT | O_WRONLY | O_TRUNC, 0644);
    if (fd < 0 || !write_text(fd, "nested")) {
        return 11;
    }
    close(fd);
    if (symlink("dir/file", "link2") != 0 || symlink("dir", "dirlink") != 0) {
        return 12;
    }
    fd = open("link2", O_RDONLY);
    if (fd < 0 || !read_text(fd, "nested")) {
        return 13;
    }
    close(fd);
    fd = open("dirlink/file", O_RDONLY);
    if (fd < 0 || !read_text(fd, "nested")) {
        return 14;
    }
    close(fd);
    if (symlink("newtarget", "dangling") != 0) {
        return 15;
    }
    fd = open("dangling", O_CREAT | O_RDWR, 0600);
    if (fd < 0 || !write_text(fd, "created")) {
        return 16;
    }
    close(fd);
    if (lstat("dangling", &info) != 0 || !S_ISLNK(info.st_mode)) {
        return 17;
    }
    if (stat("newtarget", &info) != 0) {
        return 18;
    }
    if (info.st_size != 7) {
        return 18;
    }
    if (symlink("cycle-b", "cycle-a") != 0 || symlink("cycle-a", "cycle-b") != 0) {
        return 19;
    }
    if (open("cycle-a", O_RDONLY) != -1 || errno != ELOOP) {
        return 20;
    }
    if (link("target", "hard") != 0) {
        return 21;
    }
    if (lstat("target", &info) != 0 || info.st_nlink != 2) {
        return 22;
    }
    const auto dirfd = open(".", O_RDONLY | O_DIRECTORY);
    if (dirfd < 0 || readlinkat(dirfd, "link", target, sizeof(target)) != 6) {
        return 23;
    }
    close(dirfd);
    if (unlink("link") != 0) {
        return 24;
    }
    fd = open("target", O_RDONLY);
    if (fd < 0 || !read_text(fd, "payload")) {
        return 25;
    }
    close(fd);
    if (unlinkat(AT_FDCWD, "hard", AT_REMOVEDIR) != -1 || errno != ENOTDIR) {
        return 26;
    }
    chdir("/");
    return report("symlinks-ok\n");
}

int32_t permissions() {
    constexpr char MINIOS_LAB_FS_PERM_DIR[] = "/tmp/abi/fs-perm";
    constexpr uint32_t MINIOS_LAB_FS_USER_ID = 1000;
    constexpr uint32_t MINIOS_LAB_FS_GROUP_ID = 1000;
    constexpr uint32_t MINIOS_LAB_FS_EXTRA_GROUP_ID = 5000;
    constexpr uint32_t MINIOS_LAB_FS_OTHER_GROUP_ID = 6000;
    constexpr mode_t MINIOS_LAB_FS_OWNED_MODE = 0644;
    const auto made = mkdir(MINIOS_LAB_FS_PERM_DIR, 0777);
    if (made && errno != EEXIST) {
        return 1;
    }
    if (chmod(MINIOS_LAB_FS_PERM_DIR, 0777) != 0 || chown(MINIOS_LAB_FS_PERM_DIR, 1000, 1000) != 0) {
        return 2;
    }
    auto fd = open("/tmp/abi/fs-perm/root-only", O_CREAT | O_RDWR | O_TRUNC, 0600);
    if (fd < 0 || !write_text(fd, "secret")) {
        return 3;
    }
    close(fd);
    fd = open("/tmp/abi/fs-perm/public", O_CREAT | O_RDWR | O_TRUNC, 0644);
    if (fd < 0 || !write_text(fd, "public")) {
        return 4;
    }
    close(fd);
    fd = open("/tmp/abi/fs-perm/group-readable", O_CREAT | O_RDWR | O_TRUNC, 0640);
    if (fd < 0 || !write_text(fd, "group")) {
        return 30;
    }
    close(fd);
    if (chown("/tmp/abi/fs-perm/group-readable", 0, MINIOS_LAB_FS_EXTRA_GROUP_ID) != 0) {
        return 31;
    }
    constexpr uint32_t MINIOS_LAB_FS_BULK_GROUP_COUNT = 32;
    constexpr uint32_t MINIOS_LAB_FS_BULK_GROUP_BASE = 7000;
    gid_t bulk_groups[MINIOS_LAB_FS_BULK_GROUP_COUNT]{};
    for (uint32_t i = 0; i < MINIOS_LAB_FS_BULK_GROUP_COUNT; ++i) {
        bulk_groups[i] = MINIOS_LAB_FS_BULK_GROUP_BASE + i;
    }
    if (setgroups(MINIOS_LAB_FS_BULK_GROUP_COUNT, bulk_groups) != 0) {
        return 40;
    }
    if (getgroups(0, nullptr) != static_cast<int32_t>(MINIOS_LAB_FS_BULK_GROUP_COUNT)) {
        return 41;
    }
    gid_t bulk_listed[MINIOS_LAB_FS_BULK_GROUP_COUNT]{};
    if (getgroups(MINIOS_LAB_FS_BULK_GROUP_COUNT, bulk_listed) !=
        static_cast<int32_t>(MINIOS_LAB_FS_BULK_GROUP_COUNT)) {
        return 42;
    }
    for (uint32_t i = 0; i < MINIOS_LAB_FS_BULK_GROUP_COUNT; ++i) {
        if (bulk_listed[i] != bulk_groups[i]) {
            return 43;
        }
    }
    if (setgroups(0, nullptr) != 0) {
        return 44;
    }
    const auto child = fork();
    if (child < 0) {
        return 5;
    }
    if (!child) {
        if (chdir(MINIOS_LAB_FS_PERM_DIR) != 0) {
            _exit(1);
        }
        const gid_t supplementary[2] = {MINIOS_LAB_FS_EXTRA_GROUP_ID, MINIOS_LAB_FS_OTHER_GROUP_ID};
        if (setgroups(2, supplementary) != 0) {
            _exit(20);
        }
        if (getgroups(0, nullptr) != 2) {
            _exit(21);
        }
        gid_t listed[2]{};
        if (getgroups(2, listed) != 2 || listed[1] != MINIOS_LAB_FS_OTHER_GROUP_ID) {
            _exit(22);
        }
        if (getgroups(1, listed) != -1 || errno != EINVAL) {
            _exit(23);
        }
        if (setresgid(MINIOS_LAB_FS_GROUP_ID, MINIOS_LAB_FS_GROUP_ID, MINIOS_LAB_FS_GROUP_ID) != 0) {
            _exit(2);
        }
        if (setresuid(MINIOS_LAB_FS_USER_ID, MINIOS_LAB_FS_USER_ID, MINIOS_LAB_FS_USER_ID) != 0) {
            _exit(3);
        }
        if (getuid() != MINIOS_LAB_FS_USER_ID || geteuid() != MINIOS_LAB_FS_USER_ID) {
            _exit(4);
        }
        if (getgid() != MINIOS_LAB_FS_GROUP_ID || getegid() != MINIOS_LAB_FS_GROUP_ID) {
            _exit(5);
        }
        if (setuid(0) != -1 || errno != EPERM) {
            _exit(6);
        }
        const auto readable = open("group-readable", O_RDONLY);
        if (readable < 0 || !read_text(readable, "group")) {
            _exit(24);
        }
        close(readable);
        if (setgroups(0, nullptr) != -1 || errno != EPERM) {
            _exit(25);
        }
        if (open("root-only", O_RDONLY) != -1 || errno != EACCES) {
            _exit(7);
        }
        if (open("public", O_WRONLY) != -1 || errno != EACCES) {
            _exit(8);
        }
        if (access("public", R_OK) != 0) {
            _exit(9);
        }
        if (access("root-only", R_OK) != -1 || errno != EACCES) {
            _exit(10);
        }
        const auto old_mask = umask(0077);
        const auto owned = open("owned", O_CREAT | O_RDWR | O_TRUNC, 0666);
        if (owned < 0 || !write_text(owned, "user")) {
            _exit(11);
        }
        struct stat info{};
        if (fstat(owned, &info) != 0) {
            _exit(12);
        }
        if (info.st_uid != MINIOS_LAB_FS_USER_ID || info.st_gid != MINIOS_LAB_FS_GROUP_ID) {
            _exit(13);
        }
        if ((info.st_mode & 0777) != 0600) {
            _exit(14);
        }
        close(owned);
        umask(old_mask);
        if (chmod("owned", 0640) != 0) {
            _exit(15);
        }
        if (fchmodat(AT_FDCWD, "owned", MINIOS_LAB_FS_OWNED_MODE, 0) != 0) {
            _exit(16);
        }
        if (chown("owned", 0, 0) != -1 || errno != EPERM) {
            _exit(17);
        }
        _exit(0);
    }
    int32_t status = 0;
    if (waitpid(child, &status, 0) != child) {
        return 6;
    }
    if (!WIFEXITED(status) || WEXITSTATUS(status) != 0) {
        return 20 + (WIFEXITED(status) ? WEXITSTATUS(status) : 40);
    }
    struct stat info{};
    if (stat("/tmp/abi/fs-perm/owned", &info) != 0) {
        return 7;
    }
    if (info.st_uid != MINIOS_LAB_FS_USER_ID || info.st_gid != MINIOS_LAB_FS_GROUP_ID) {
        return 8;
    }
    if ((info.st_mode & 0777) != MINIOS_LAB_FS_OWNED_MODE) {
        return 9;
    }
    if (chown("/tmp/abi/fs-perm/owned", 0, 0) != 0) {
        return 10;
    }
    return report("permissions-ok\n");
}
struct LabCapHeader {
    uint32_t version;
    int32_t pid;
};

struct LabCapData {
    uint32_t effective;
    uint32_t permitted;
    uint32_t inheritable;
};
static_assert(sizeof(LabCapHeader) == 8);
static_assert(sizeof(LabCapData) == 12);

constexpr uint32_t MINIOS_LAB_FS_CAP_VERSION = 0x20080522U;
constexpr uint32_t MINIOS_LAB_FS_CAP_CHOWN = 1U << 0;
constexpr uint32_t MINIOS_LAB_FS_CAP_DAC_OVERRIDE = 1U << 1;
constexpr uint32_t MINIOS_LAB_FS_CAP_FOWNER = 1U << 3;
constexpr uint32_t MINIOS_LAB_FS_CAP_SETGID = 1U << 6;
constexpr uint32_t MINIOS_LAB_FS_CAP_SETUID = 1U << 7;

bool get_capabilities(LabCapData data[2]) {
    LabCapHeader header{MINIOS_LAB_FS_CAP_VERSION, 0};
    data[0] = {};
    data[1] = {};
    return syscall(SYS_capget, &header, data) == 0;
}

bool set_effective_capabilities(uint32_t effective_low) {
    LabCapData current[2]{};
    if (!get_capabilities(current)) {
        return false;
    }
    current[0].effective = effective_low;
    LabCapHeader header{MINIOS_LAB_FS_CAP_VERSION, 0};
    return syscall(SYS_capset, &header, current) == 0;
}

struct LabStatxTimestamp {
    int64_t seconds;
    uint32_t nanoseconds;
    uint32_t reserved;
};

struct LabStatx {
    uint32_t mask;
    uint32_t block_size;
    uint64_t attributes;
    uint32_t links;
    uint32_t uid;
    uint32_t gid;
    uint16_t mode;
    uint16_t reserved0;
    uint64_t ino;
    uint64_t size;
    uint64_t blocks;
    uint64_t attributes_mask;
    LabStatxTimestamp atime;
    LabStatxTimestamp btime;
    LabStatxTimestamp ctime;
    LabStatxTimestamp mtime;
    uint32_t device_major;
    uint32_t device_minor;
    uint32_t rdevice_major;
    uint32_t rdevice_minor;
    uint64_t reserved[14];
};
static_assert(sizeof(LabStatx) == 256);

int32_t timestamps() {
    constexpr char MINIOS_LAB_FS_TIME_PATH[] = "/tmp/abi/fs-times";
    constexpr int64_t MINIOS_LAB_FS_TIME_WAIT_NS = 5000000LL;
    constexpr uint32_t MINIOS_LAB_FS_TIME_STATX_BASIC_MASK = 0x7ff;
    constexpr uint32_t MINIOS_LAB_FS_TIME_STATX_ATIME_BIT = 0x20;
    constexpr uint32_t MINIOS_LAB_FS_TIME_STATX_MTIME_BIT = 0x40;
    constexpr uint32_t MINIOS_LAB_FS_TIME_STATX_CTIME_BIT = 0x80;
    unlink(MINIOS_LAB_FS_TIME_PATH);
    auto fd = open(MINIOS_LAB_FS_TIME_PATH, O_CREAT | O_RDWR | O_TRUNC, 0640);
    if (fd < 0 || !write_text(fd, "a")) {
        return 1;
    }
    close(fd);
    struct stat info{};
    if (stat(MINIOS_LAB_FS_TIME_PATH, &info) != 0) {
        return 2;
    }
    if (info.st_atim.tv_sec == 0 && info.st_atim.tv_nsec == 0) {
        return 3;
    }
    if (info.st_mtim.tv_sec == 0 && info.st_mtim.tv_nsec == 0) {
        return 4;
    }
    if (info.st_ctim.tv_sec == 0 && info.st_ctim.tv_nsec == 0) {
        return 5;
    }
    const timespec fixed[2] = {{100, 123456789}, {200, 987654321}};
    if (utimensat(AT_FDCWD, MINIOS_LAB_FS_TIME_PATH, fixed, 0) != 0) {
        return 6;
    }
    if (stat(MINIOS_LAB_FS_TIME_PATH, &info) != 0) {
        return 7;
    }
    if (info.st_atim.tv_sec != 100 || info.st_atim.tv_nsec != 123456789) {
        return 8;
    }
    if (info.st_mtim.tv_sec != 200 || info.st_mtim.tv_nsec != 987654321) {
        return 9;
    }
    if (info.st_ctim.tv_sec == 0 && info.st_ctim.tv_nsec == 0) {
        return 10;
    }
    LabStatx extended{};
    if (syscall(SYS_statx, AT_FDCWD, MINIOS_LAB_FS_TIME_PATH, 0, MINIOS_LAB_FS_TIME_STATX_BASIC_MASK, &extended) != 0) {
        return 11;
    }
    const auto time_mask =
        MINIOS_LAB_FS_TIME_STATX_ATIME_BIT | MINIOS_LAB_FS_TIME_STATX_MTIME_BIT | MINIOS_LAB_FS_TIME_STATX_CTIME_BIT;
    if ((extended.mask & time_mask) != time_mask) {
        return 12;
    }
    if (extended.atime.seconds != 100 || extended.atime.nanoseconds != 123456789) {
        return 13;
    }
    if (extended.mtime.seconds != 200 || extended.mtime.nanoseconds != 987654321) {
        return 14;
    }
    const timespec partial[2] = {{0, UTIME_OMIT}, {300, 0}};
    if (utimensat(AT_FDCWD, MINIOS_LAB_FS_TIME_PATH, partial, 0) != 0) {
        return 15;
    }
    if (stat(MINIOS_LAB_FS_TIME_PATH, &info) != 0) {
        return 16;
    }
    if (info.st_atim.tv_sec != 100 || info.st_mtim.tv_sec != 300) {
        return 17;
    }
    const timespec old[2] = {{0, 1}, {0, 1}};
    if (utimensat(AT_FDCWD, MINIOS_LAB_FS_TIME_PATH, old, 0) != 0) {
        return 18;
    }
    wait_monotonic_ns(MINIOS_LAB_FS_TIME_WAIT_NS);
    fd = open(MINIOS_LAB_FS_TIME_PATH, O_RDWR);
    if (fd < 0) {
        return 19;
    }
    char byte = 0;
    if (read(fd, &byte, 1) != 1 || byte != 'a') {
        return 20;
    }
    if (stat(MINIOS_LAB_FS_TIME_PATH, &info) != 0) {
        return 21;
    }
    if (info.st_atim.tv_sec == 0 && info.st_atim.tv_nsec == 1) {
        return 22;
    }
    if (write_text(fd, "b") == false) {
        return 23;
    }
    if (fstat(fd, &info) != 0) {
        return 24;
    }
    const auto changed_mtime = info.st_mtim.tv_sec != 0 || info.st_mtim.tv_nsec != 1;
    if (!changed_mtime) {
        return 25;
    }
    close(fd);
    const timespec earlier[2] = {{1, 1}, {1, 1}};
    if (utimensat(AT_FDCWD, MINIOS_LAB_FS_TIME_PATH, earlier, 0) != 0) {
        return 26;
    }
    if (stat(MINIOS_LAB_FS_TIME_PATH, &info) != 0) {
        return 27;
    }
    const auto before_ctime = info.st_ctim;
    wait_monotonic_ns(MINIOS_LAB_FS_TIME_WAIT_NS);
    if (chmod(MINIOS_LAB_FS_TIME_PATH, 0600) != 0) {
        return 28;
    }
    if (stat(MINIOS_LAB_FS_TIME_PATH, &info) != 0) {
        return 29;
    }
    if (info.st_ctim.tv_sec == before_ctime.tv_sec && info.st_ctim.tv_nsec == before_ctime.tv_nsec) {
        return 30;
    }
    if (info.st_mtim.tv_sec != 1 || info.st_mtim.tv_nsec != 1) {
        return 31;
    }
    unlink(MINIOS_LAB_FS_TIME_PATH);
    return report("timestamps-ok\n");
}
int32_t capabilities() {
    constexpr char MINIOS_LAB_FS_CAP_PATH[] = "/tmp/abi/fs-capabilities";
    constexpr uint32_t MINIOS_LAB_FS_CAP_OWNER = 1000;
    LabCapData caps[2]{};
    if (!get_capabilities(caps)) {
        return 1;
    }
    const auto required = MINIOS_LAB_FS_CAP_CHOWN | MINIOS_LAB_FS_CAP_DAC_OVERRIDE | MINIOS_LAB_FS_CAP_FOWNER |
                          MINIOS_LAB_FS_CAP_SETGID | MINIOS_LAB_FS_CAP_SETUID;
    if ((caps[0].effective & required) != required || (caps[0].permitted & required) != required) {
        return 2;
    }
    unlink(MINIOS_LAB_FS_CAP_PATH);
    auto fd = open(MINIOS_LAB_FS_CAP_PATH, O_CREAT | O_RDWR | O_TRUNC, 0600);
    if (fd < 0 || !write_text(fd, "cap")) {
        return 3;
    }
    close(fd);
    if (chown(MINIOS_LAB_FS_CAP_PATH, MINIOS_LAB_FS_CAP_OWNER, MINIOS_LAB_FS_CAP_OWNER) != 0) {
        return 4;
    }
    const auto low_effective = caps[0].effective;
    if (!set_effective_capabilities(low_effective & ~MINIOS_LAB_FS_CAP_DAC_OVERRIDE)) {
        return 5;
    }
    if (open(MINIOS_LAB_FS_CAP_PATH, O_WRONLY) != -1 || errno != EACCES) {
        return 6;
    }
    if (!set_effective_capabilities(low_effective)) {
        return 7;
    }
    fd = open(MINIOS_LAB_FS_CAP_PATH, O_RDONLY);
    if (fd < 0) {
        return 8;
    }
    close(fd);
    if (!set_effective_capabilities(low_effective & ~MINIOS_LAB_FS_CAP_CHOWN)) {
        return 9;
    }
    if (chown(MINIOS_LAB_FS_CAP_PATH, 0, 0) != -1 || errno != EPERM) {
        return 10;
    }
    if (!set_effective_capabilities(low_effective)) {
        return 11;
    }
    if (chown(MINIOS_LAB_FS_CAP_PATH, 0, 0) != 0) {
        return 12;
    }
    if (chown(MINIOS_LAB_FS_CAP_PATH, MINIOS_LAB_FS_CAP_OWNER, MINIOS_LAB_FS_CAP_OWNER) != 0) {
        return 24;
    }
    if (!set_effective_capabilities(low_effective & ~MINIOS_LAB_FS_CAP_FOWNER)) {
        return 13;
    }
    if (chmod(MINIOS_LAB_FS_CAP_PATH, 0644) != -1 || errno != EPERM) {
        return 14;
    }
    if (!set_effective_capabilities(low_effective)) {
        return 15;
    }
    if (chmod(MINIOS_LAB_FS_CAP_PATH, 0644) != 0) {
        return 16;
    }
    if (!set_effective_capabilities(low_effective & ~MINIOS_LAB_FS_CAP_SETUID)) {
        return 17;
    }
    if (setuid(MINIOS_LAB_FS_CAP_OWNER) != -1 || errno != EPERM) {
        return 18;
    }
    if (!set_effective_capabilities(low_effective)) {
        return 19;
    }
    if (!set_effective_capabilities(low_effective & ~MINIOS_LAB_FS_CAP_SETGID)) {
        return 20;
    }
    if (setgid(MINIOS_LAB_FS_CAP_OWNER) != -1 || errno != EPERM) {
        return 21;
    }
    if (!set_effective_capabilities(low_effective)) {
        return 22;
    }
    if (!get_capabilities(caps) || (caps[0].effective & required) != required) {
        return 23;
    }
    unlink(MINIOS_LAB_FS_CAP_PATH);
    return report("capabilities-ok\n");
}
struct LabAclEntry {
    uint16_t tag;
    uint16_t permission;
    uint32_t id;
};

void encode_acl(const LabAclEntry* entries, size_t count, uint8_t* out, size_t& length) {
    out[0] = 2;
    out[1] = 0;
    out[2] = 0;
    out[3] = 0;
    length = 4;
    for (size_t i = 0; i < count; ++i) {
        out[length++] = static_cast<uint8_t>(entries[i].tag & 0xFFU);
        out[length++] = static_cast<uint8_t>((entries[i].tag >> 8) & 0xFFU);
        out[length++] = static_cast<uint8_t>(entries[i].permission & 0xFFU);
        out[length++] = static_cast<uint8_t>((entries[i].permission >> 8) & 0xFFU);
        out[length++] = static_cast<uint8_t>(entries[i].id & 0xFFU);
        out[length++] = static_cast<uint8_t>((entries[i].id >> 8) & 0xFFU);
        out[length++] = static_cast<uint8_t>((entries[i].id >> 16) & 0xFFU);
        out[length++] = static_cast<uint8_t>((entries[i].id >> 24) & 0xFFU);
    }
}

bool xattr_matches(const char* path, const char* name, const uint8_t* expected, size_t length) {
    uint8_t buffer[256]{};
    const auto got = getxattr(path, name, buffer, sizeof(buffer));
    if (got != static_cast<ssize_t>(length)) {
        return false;
    }
    return memcmp(buffer, expected, length) == 0;
}

bool list_contains(const char* path, const char* wanted) {
    char buffer[1024]{};
    const auto length = listxattr(path, buffer, sizeof(buffer));
    if (length < 0) {
        return false;
    }
    size_t offset = 0;
    while (offset < static_cast<size_t>(length)) {
        const char* name = buffer + offset;
        const auto name_length = strlen(name);
        if (strcmp(name, wanted) == 0) {
            return true;
        }
        offset += name_length + 1;
    }
    return false;
}

constexpr size_t MINIOS_LAB_FS_XATTR_DYNAMIC_ENTRY_COUNT = 24;
constexpr size_t MINIOS_LAB_FS_XATTR_LARGE_BYTES = 20000;

bool dynamic_xattr_roundtrip(const char* path) {
    static uint8_t large_value[MINIOS_LAB_FS_XATTR_LARGE_BYTES];
    static uint8_t readback[MINIOS_LAB_FS_XATTR_LARGE_BYTES];
    for (size_t i = 0; i < sizeof(large_value); ++i) {
        large_value[i] = static_cast<uint8_t>((i * 37U + 11U) & 0xFFU);
    }
    if (setxattr(path, "user.large", large_value, sizeof(large_value), 0) != 0) {
        return false;
    }
    if (getxattr(path, "user.large", nullptr, 0) != static_cast<ssize_t>(sizeof(large_value))) {
        return false;
    }
    uint8_t small[64]{};
    if (getxattr(path, "user.large", small, sizeof(small)) != -1 || errno != ERANGE) {
        return false;
    }
    memset(readback, 0, sizeof(readback));
    if (getxattr(path, "user.large", readback, sizeof(readback)) != static_cast<ssize_t>(sizeof(large_value)) ||
        memcmp(readback, large_value, sizeof(large_value)) != 0) {
        return false;
    }
    for (size_t i = 0; i < MINIOS_LAB_FS_XATTR_DYNAMIC_ENTRY_COUNT; ++i) {
        char name[11] = "user.dyn00";
        char value[9] = "value-00";
        name[8] = static_cast<char>('0' + (i / 10));
        name[9] = static_cast<char>('0' + (i % 10));
        value[6] = static_cast<char>('0' + (i / 10));
        value[7] = static_cast<char>('0' + (i % 10));
        if (setxattr(path, name, value, 8, 0) != 0) {
            return false;
        }
        if (!xattr_matches(path, name, reinterpret_cast<const uint8_t*>(value), 8)) {
            return false;
        }
        if (!list_contains(path, name)) {
            return false;
        }
    }
    const char small_value[] = "small";
    if (setxattr(path, "user.large", small_value, sizeof(small_value) - 1, XATTR_REPLACE) != 0) {
        return false;
    }
    if (!xattr_matches(path, "user.large", reinterpret_cast<const uint8_t*>(small_value), sizeof(small_value) - 1)) {
        return false;
    }
    for (size_t i = 0; i < MINIOS_LAB_FS_XATTR_DYNAMIC_ENTRY_COUNT; ++i) {
        char name[11] = "user.dyn00";
        name[8] = static_cast<char>('0' + (i / 10));
        name[9] = static_cast<char>('0' + (i % 10));
        if (removexattr(path, name) != 0) {
            return false;
        }
    }
    if (removexattr(path, "user.large") != 0) {
        return false;
    }
    if (getxattr(path, "user.large", nullptr, 0) != -1 || errno != ENODATA) {
        return false;
    }
    return true;
}

int32_t run_as_uid_gid(uint32_t uid, uint32_t gid, const char* const* paths, const int* flags, size_t count) {
    const auto child = fork();
    if (child < 0) {
        return -1;
    }
    if (!child) {
        if (setgroups(0, nullptr) != 0) {
            _exit(10);
        }
        if (setresgid(gid, gid, gid) != 0) {
            _exit(11);
        }
        if (setresuid(uid, uid, uid) != 0) {
            _exit(12);
        }
        for (size_t i = 0; i < count; ++i) {
            const auto fd = open(paths[i], flags[i]);
            const auto expected = (flags[i] == O_RDONLY || flags[i] == O_RDWR) ? 0 : 1;
            if (expected == 0) {
                if (fd < 0) {
                    _exit(20 + static_cast<int32_t>(i));
                }
                close(fd);
            } else {
                if (fd >= 0) {
                    close(fd);
                    _exit(30 + static_cast<int32_t>(i));
                }
                if (errno != EACCES) {
                    _exit(40 + static_cast<int32_t>(i));
                }
            }
        }
        _exit(0);
    }
    int32_t status = 0;
    if (waitpid(child, &status, 0) != child) {
        return -1;
    }
    if (!WIFEXITED(status)) {
        return -2;
    }
    return WEXITSTATUS(status);
}

int32_t xattr() {
    constexpr char MINIOS_LAB_FS_XATTR_DIR[] = "/tmp/abi/fs-xattr";
    constexpr char MINIOS_LAB_FS_XATTR_FILE[] = "/tmp/abi/fs-xattr/file";
    constexpr char MINIOS_LAB_FS_XATTR_LINK[] = "/tmp/abi/fs-xattr/link";
    constexpr char MINIOS_LAB_FS_XATTR_ALPHA[] = "user.alpha";
    constexpr char MINIOS_LAB_FS_XATTR_EMPTY[] = "user.empty";
    constexpr char MINIOS_LAB_FS_XATTR_MISSING[] = "user.missing";
    constexpr char MINIOS_LAB_FS_XATTR_TRUSTED[] = "trusted.example";
    constexpr char MINIOS_LAB_FS_XATTR_UNKNOWN[] = "unknown.example";
    constexpr char MINIOS_LAB_FS_XATTR_ACL_ACCESS[] = "system.posix_acl_access";
    constexpr char MINIOS_LAB_FS_XATTR_ACL_DEFAULT[] = "system.posix_acl_default";
    constexpr uint16_t MINIOS_LAB_FS_ACL_USER_OBJ = 0x01;
    constexpr uint16_t MINIOS_LAB_FS_ACL_USER = 0x02;
    constexpr uint16_t MINIOS_LAB_FS_ACL_GROUP_OBJ = 0x04;
    constexpr uint16_t MINIOS_LAB_FS_ACL_GROUP = 0x08;
    constexpr uint16_t MINIOS_LAB_FS_ACL_MASK = 0x10;
    constexpr uint16_t MINIOS_LAB_FS_ACL_OTHER = 0x20;
    constexpr uint16_t MINIOS_LAB_FS_ACL_NAMED_USER_ID = 1000;
    constexpr uint16_t MINIOS_LAB_FS_ACL_NAMED_GROUP_ID = 5000;
    constexpr uint32_t MINIOS_LAB_FS_ACL_SPECIAL_ID = 0xFFFFFFFFU;
    constexpr char MINIOS_LAB_FS_XATTR_INHERIT_DIR[] = "/tmp/abi/fs-xattr/inherit";
    constexpr char MINIOS_LAB_FS_XATTR_CHILD_FILE[] = "/tmp/abi/fs-xattr/inherit/child";
    constexpr char MINIOS_LAB_FS_XATTR_CHILD_DIR[] = "/tmp/abi/fs-xattr/inherit/sub";
    constexpr char MINIOS_LAB_FS_XATTR_PLAIN_FILE[] = "/tmp/abi/fs-xattr/plain";
    unlink(MINIOS_LAB_FS_XATTR_PLAIN_FILE);
    (void)mkdir(MINIOS_LAB_FS_XATTR_DIR, 0777);
    const auto root_fd = open(MINIOS_LAB_FS_XATTR_FILE, O_CREAT | O_RDWR | O_TRUNC, 0600);
    if (root_fd < 0 || !write_text(root_fd, "xattr")) {
        return 1;
    }
    close(root_fd);
    if (setxattr(MINIOS_LAB_FS_XATTR_FILE, MINIOS_LAB_FS_XATTR_ALPHA, "one", 3, 0) != 0) {
        return 2;
    }
    if (getxattr(MINIOS_LAB_FS_XATTR_FILE, MINIOS_LAB_FS_XATTR_ALPHA, nullptr, 0) != 3) {
        return 3;
    }
    char small[2]{};
    if (getxattr(MINIOS_LAB_FS_XATTR_FILE, MINIOS_LAB_FS_XATTR_ALPHA, small, sizeof(small)) != -1 || errno != ERANGE) {
        return 4;
    }
    char value[16]{};
    if (getxattr(MINIOS_LAB_FS_XATTR_FILE, MINIOS_LAB_FS_XATTR_ALPHA, value, sizeof(value)) != 3 ||
        memcmp(value, "one", 3) != 0) {
        return 5;
    }
    if (setxattr(MINIOS_LAB_FS_XATTR_FILE, MINIOS_LAB_FS_XATTR_ALPHA, "two", 3, XATTR_CREATE) != -1 ||
        errno != EEXIST) {
        return 6;
    }
    if (setxattr(MINIOS_LAB_FS_XATTR_FILE, MINIOS_LAB_FS_XATTR_MISSING, "two", 3, XATTR_REPLACE) != -1 ||
        errno != ENODATA) {
        return 7;
    }
    if (setxattr(MINIOS_LAB_FS_XATTR_FILE, MINIOS_LAB_FS_XATTR_ALPHA, "two", 3, XATTR_REPLACE) != 0) {
        return 8;
    }
    if (getxattr(MINIOS_LAB_FS_XATTR_FILE, MINIOS_LAB_FS_XATTR_ALPHA, value, sizeof(value)) != 3) {
        return 8;
    }
    if (memcmp(value, "two", 3) != 0) {
        return 8;
    }
    if (setxattr(MINIOS_LAB_FS_XATTR_FILE, MINIOS_LAB_FS_XATTR_EMPTY, "", 0, 0) != 0 ||
        getxattr(MINIOS_LAB_FS_XATTR_FILE, MINIOS_LAB_FS_XATTR_EMPTY, nullptr, 0) != 0) {
        return 9;
    }
    if (!list_contains(MINIOS_LAB_FS_XATTR_FILE, MINIOS_LAB_FS_XATTR_ALPHA) ||
        !list_contains(MINIOS_LAB_FS_XATTR_FILE, MINIOS_LAB_FS_XATTR_EMPTY)) {
        return 10;
    }
    const auto list_fd = open(MINIOS_LAB_FS_XATTR_FILE, O_RDONLY);
    if (list_fd < 0) {
        return 11;
    }
    char listed[1024]{};
    if (fgetxattr(list_fd, MINIOS_LAB_FS_XATTR_ALPHA, value, sizeof(value)) != 3) {
        close(list_fd);
        return 12;
    }
    if (flistxattr(list_fd, listed, sizeof(listed)) <= 0) {
        close(list_fd);
        return 13;
    }
    if (fremovexattr(list_fd, MINIOS_LAB_FS_XATTR_EMPTY) != 0) {
        close(list_fd);
        return 14;
    }
    if (fsetxattr(list_fd, MINIOS_LAB_FS_XATTR_EMPTY, "x", 1, 0) != 0) {
        close(list_fd);
        return 15;
    }
    close(list_fd);
    if (removexattr(MINIOS_LAB_FS_XATTR_FILE, MINIOS_LAB_FS_XATTR_ALPHA) != 0) {
        return 16;
    }
    if (removexattr(MINIOS_LAB_FS_XATTR_FILE, MINIOS_LAB_FS_XATTR_ALPHA) != -1 || errno != ENODATA) {
        return 17;
    }
    if (getxattr(MINIOS_LAB_FS_XATTR_FILE, MINIOS_LAB_FS_XATTR_MISSING, value, sizeof(value)) != -1 ||
        errno != ENODATA) {
        return 18;
    }
    if (setxattr(MINIOS_LAB_FS_XATTR_FILE, "", "x", 1, 0) != -1 || errno != ERANGE) {
        return 19;
    }
    char long_name[257]{};
    memset(long_name, 'a', 256);
    long_name[0] = 'u';
    long_name[1] = 's';
    long_name[2] = 'e';
    long_name[3] = 'r';
    long_name[4] = '.';
    if (setxattr(MINIOS_LAB_FS_XATTR_FILE, long_name, "x", 1, 0) != -1 || errno != ERANGE) {
        return 20;
    }
    if (setxattr(MINIOS_LAB_FS_XATTR_FILE, MINIOS_LAB_FS_XATTR_UNKNOWN, "x", 1, 0) != -1 || errno != EOPNOTSUPP) {
        return 21;
    }
    if (setxattr(MINIOS_LAB_FS_XATTR_FILE, MINIOS_LAB_FS_XATTR_TRUSTED, "trusted", 7, 0) != 0) {
        return 22;
    }
    if (!xattr_matches(MINIOS_LAB_FS_XATTR_FILE, MINIOS_LAB_FS_XATTR_TRUSTED,
                       reinterpret_cast<const uint8_t*>("trusted"), 7)) {
        return 23;
    }
    if (removexattr(MINIOS_LAB_FS_XATTR_FILE, MINIOS_LAB_FS_XATTR_TRUSTED) != 0) {
        return 24;
    }
    uint8_t too_big = 0;
    if (setxattr(MINIOS_LAB_FS_XATTR_FILE, "user.big", &too_big, 70000, 0) != -1 || errno != E2BIG) {
        return 25;
    }
    unlink(MINIOS_LAB_FS_XATTR_LINK);
    if (symlink(MINIOS_LAB_FS_XATTR_FILE, MINIOS_LAB_FS_XATTR_LINK) != 0) {
        return 26;
    }
    if (lsetxattr(MINIOS_LAB_FS_XATTR_LINK, "user.link", "x", 1, 0) != -1 || errno != EPERM) {
        return 27;
    }
    if (lgetxattr(MINIOS_LAB_FS_XATTR_LINK, "user.link", value, sizeof(value)) != -1 || errno != ENODATA) {
        return 28;
    }
    if (llistxattr(MINIOS_LAB_FS_XATTR_LINK, listed, sizeof(listed)) != 0) {
        return 29;
    }
    // Access ACL: named user rw, named group r under mask rw, other none.
    const LabAclEntry access_entries[] = {
        {MINIOS_LAB_FS_ACL_USER_OBJ, 6, MINIOS_LAB_FS_ACL_SPECIAL_ID},
        {MINIOS_LAB_FS_ACL_USER, 6, MINIOS_LAB_FS_ACL_NAMED_USER_ID},
        {MINIOS_LAB_FS_ACL_GROUP_OBJ, 0, MINIOS_LAB_FS_ACL_SPECIAL_ID},
        {MINIOS_LAB_FS_ACL_GROUP, 4, MINIOS_LAB_FS_ACL_NAMED_GROUP_ID},
        {MINIOS_LAB_FS_ACL_MASK, 6, MINIOS_LAB_FS_ACL_SPECIAL_ID},
        {MINIOS_LAB_FS_ACL_OTHER, 0, MINIOS_LAB_FS_ACL_SPECIAL_ID},
    };
    uint8_t acl_buffer[128]{};
    size_t acl_length = 0;
    encode_acl(access_entries, sizeof(access_entries) / sizeof(access_entries[0]), acl_buffer, acl_length);
    if (setxattr(MINIOS_LAB_FS_XATTR_FILE, MINIOS_LAB_FS_XATTR_ACL_ACCESS, acl_buffer, acl_length, 0) != 0) {
        return 30;
    }
    struct stat info{};
    if (stat(MINIOS_LAB_FS_XATTR_FILE, &info) != 0) {
        return 31;
    }
    if ((info.st_mode & 0777) != 0660) {
        return 31;
    }
    if (!xattr_matches(MINIOS_LAB_FS_XATTR_FILE, MINIOS_LAB_FS_XATTR_ACL_ACCESS, acl_buffer, acl_length)) {
        return 32;
    }
    if (!list_contains(MINIOS_LAB_FS_XATTR_FILE, MINIOS_LAB_FS_XATTR_ACL_ACCESS)) {
        return 33;
    }
    const char* const allowed_paths[] = {MINIOS_LAB_FS_XATTR_FILE};
    const int allowed_flags[] = {O_RDWR};
    if (run_as_uid_gid(MINIOS_LAB_FS_ACL_NAMED_USER_ID, 2000, allowed_paths, allowed_flags, 1) != 0) {
        return 34;
    }
    const char* const group_read_paths[] = {MINIOS_LAB_FS_XATTR_FILE};
    const int group_read_flags[] = {O_RDONLY};
    if (run_as_uid_gid(3000, MINIOS_LAB_FS_ACL_NAMED_GROUP_ID, group_read_paths, group_read_flags, 1) != 0) {
        return 35;
    }
    const char* const group_write_paths[] = {MINIOS_LAB_FS_XATTR_FILE};
    const int group_write_flags[] = {O_WRONLY};
    if (run_as_uid_gid(3000, MINIOS_LAB_FS_ACL_NAMED_GROUP_ID, group_write_paths, group_write_flags, 1) != 0) {
        return 36;
    }
    const char* const other_paths[] = {MINIOS_LAB_FS_XATTR_FILE};
    const int other_flags[] = {O_WRONLY};
    if (run_as_uid_gid(4000, 4000, other_paths, other_flags, 1) != 0) {
        return 37;
    }
    const auto saved_mask = umask(0022);
    if (chmod(MINIOS_LAB_FS_XATTR_FILE, 0640) != 0) {
        umask(saved_mask);
        return 38;
    }
    const LabAclEntry chmod_entries[] = {
        {MINIOS_LAB_FS_ACL_USER_OBJ, 6, MINIOS_LAB_FS_ACL_SPECIAL_ID},
        {MINIOS_LAB_FS_ACL_USER, 6, MINIOS_LAB_FS_ACL_NAMED_USER_ID},
        {MINIOS_LAB_FS_ACL_GROUP_OBJ, 0, MINIOS_LAB_FS_ACL_SPECIAL_ID},
        {MINIOS_LAB_FS_ACL_GROUP, 4, MINIOS_LAB_FS_ACL_NAMED_GROUP_ID},
        {MINIOS_LAB_FS_ACL_MASK, 4, MINIOS_LAB_FS_ACL_SPECIAL_ID},
        {MINIOS_LAB_FS_ACL_OTHER, 0, MINIOS_LAB_FS_ACL_SPECIAL_ID},
    };
    uint8_t chmod_buffer[128]{};
    size_t chmod_length = 0;
    encode_acl(chmod_entries, sizeof(chmod_entries) / sizeof(chmod_entries[0]), chmod_buffer, chmod_length);
    if (stat(MINIOS_LAB_FS_XATTR_FILE, &info) != 0) {
        umask(saved_mask);
        return 39;
    }
    if ((info.st_mode & 0777) != 0640) {
        umask(saved_mask);
        return 39;
    }
    if (!xattr_matches(MINIOS_LAB_FS_XATTR_FILE, MINIOS_LAB_FS_XATTR_ACL_ACCESS, chmod_buffer, chmod_length)) {
        umask(saved_mask);
        return 40;
    }
    // Minimal ACL only sets mode bits and is not stored.
    const LabAclEntry minimal_entries[] = {
        {MINIOS_LAB_FS_ACL_USER_OBJ, 6, MINIOS_LAB_FS_ACL_SPECIAL_ID},
        {MINIOS_LAB_FS_ACL_GROUP_OBJ, 4, MINIOS_LAB_FS_ACL_SPECIAL_ID},
        {MINIOS_LAB_FS_ACL_OTHER, 0, MINIOS_LAB_FS_ACL_SPECIAL_ID},
    };
    encode_acl(minimal_entries, 3, acl_buffer, acl_length);
    if (setxattr(MINIOS_LAB_FS_XATTR_FILE, MINIOS_LAB_FS_XATTR_ACL_ACCESS, acl_buffer, acl_length, 0) != 0) {
        umask(saved_mask);
        return 41;
    }
    if (stat(MINIOS_LAB_FS_XATTR_FILE, &info) != 0) {
        umask(saved_mask);
        return 42;
    }
    if ((info.st_mode & 0777) != 0640) {
        umask(saved_mask);
        return 42;
    }
    if (getxattr(MINIOS_LAB_FS_XATTR_FILE, MINIOS_LAB_FS_XATTR_ACL_ACCESS, acl_buffer, sizeof(acl_buffer)) != -1 ||
        errno != ENODATA) {
        umask(saved_mask);
        return 43;
    }
    // Dynamic ACL capacity: more than 16 entries with named IDs at the tail.
    LabAclEntry dynamic_acl[] = {
        {MINIOS_LAB_FS_ACL_USER_OBJ, 7, MINIOS_LAB_FS_ACL_SPECIAL_ID},
        {MINIOS_LAB_FS_ACL_USER, 4, 1001},
        {MINIOS_LAB_FS_ACL_USER, 4, 1002},
        {MINIOS_LAB_FS_ACL_USER, 4, 1003},
        {MINIOS_LAB_FS_ACL_USER, 4, 1004},
        {MINIOS_LAB_FS_ACL_USER, 4, 1005},
        {MINIOS_LAB_FS_ACL_USER, 4, 1006},
        {MINIOS_LAB_FS_ACL_USER, 4, 1007},
        {MINIOS_LAB_FS_ACL_USER, 4, 1008},
        {MINIOS_LAB_FS_ACL_USER, 4, 1009},
        {MINIOS_LAB_FS_ACL_USER, 4, 1010},
        {MINIOS_LAB_FS_ACL_USER, 4, 1011},
        {MINIOS_LAB_FS_ACL_USER, 4, 1012},
        {MINIOS_LAB_FS_ACL_GROUP_OBJ, 4, MINIOS_LAB_FS_ACL_SPECIAL_ID},
        {MINIOS_LAB_FS_ACL_GROUP, 4, 5001},
        {MINIOS_LAB_FS_ACL_GROUP, 4, 5002},
        {MINIOS_LAB_FS_ACL_GROUP, 4, 5003},
        {MINIOS_LAB_FS_ACL_GROUP, 4, 5004},
        {MINIOS_LAB_FS_ACL_GROUP, 4, 5005},
        {MINIOS_LAB_FS_ACL_MASK, 6, MINIOS_LAB_FS_ACL_SPECIAL_ID},
        {MINIOS_LAB_FS_ACL_OTHER, 0, MINIOS_LAB_FS_ACL_SPECIAL_ID},
    };
    uint8_t dynamic_acl_buffer[256]{};
    size_t dynamic_acl_length = 0;
    encode_acl(dynamic_acl, sizeof(dynamic_acl) / sizeof(dynamic_acl[0]), dynamic_acl_buffer, dynamic_acl_length);
    if (setxattr(MINIOS_LAB_FS_XATTR_FILE, MINIOS_LAB_FS_XATTR_ACL_ACCESS, dynamic_acl_buffer, dynamic_acl_length, 0) !=
        0) {
        umask(saved_mask);
        return 63;
    }
    if (!xattr_matches(MINIOS_LAB_FS_XATTR_FILE, MINIOS_LAB_FS_XATTR_ACL_ACCESS, dynamic_acl_buffer,
                       dynamic_acl_length)) {
        umask(saved_mask);
        return 63;
    }
    if (stat(MINIOS_LAB_FS_XATTR_FILE, &info) != 0) {
        umask(saved_mask);
        return 64;
    }
    if ((info.st_mode & 0777) != 0760) {
        umask(saved_mask);
        return 64;
    }
    const char* const dynamic_user_read[] = {MINIOS_LAB_FS_XATTR_FILE};
    const int dynamic_user_read_flags[] = {O_RDONLY};
    if (run_as_uid_gid(1012, 2000, dynamic_user_read, dynamic_user_read_flags, 1) != 0) {
        umask(saved_mask);
        return 65;
    }
    const int dynamic_user_write_flags[] = {O_WRONLY};
    if (run_as_uid_gid(1012, 2000, dynamic_user_read, dynamic_user_write_flags, 1) != 0) {
        umask(saved_mask);
        return 65;
    }
    if (run_as_uid_gid(3000, 5005, dynamic_user_read, dynamic_user_read_flags, 1) != 0) {
        umask(saved_mask);
        return 66;
    }
    if (run_as_uid_gid(3000, 5005, dynamic_user_read, dynamic_user_write_flags, 1) != 0) {
        umask(saved_mask);
        return 66;
    }
    if (chmod(MINIOS_LAB_FS_XATTR_FILE, 0640) != 0) {
        umask(saved_mask);
        return 67;
    }
    dynamic_acl[0].permission = 6;
    dynamic_acl[19].permission = 4;
    encode_acl(dynamic_acl, sizeof(dynamic_acl) / sizeof(dynamic_acl[0]), dynamic_acl_buffer, dynamic_acl_length);
    if (!xattr_matches(MINIOS_LAB_FS_XATTR_FILE, MINIOS_LAB_FS_XATTR_ACL_ACCESS, dynamic_acl_buffer,
                       dynamic_acl_length)) {
        umask(saved_mask);
        return 67;
    }
    encode_acl(minimal_entries, 3, acl_buffer, acl_length);
    if (setxattr(MINIOS_LAB_FS_XATTR_FILE, MINIOS_LAB_FS_XATTR_ACL_ACCESS, acl_buffer, acl_length, 0) != 0) {
        umask(saved_mask);
        return 68;
    }
    if (getxattr(MINIOS_LAB_FS_XATTR_FILE, MINIOS_LAB_FS_XATTR_ACL_ACCESS, acl_buffer, sizeof(acl_buffer)) != -1 ||
        errno != ENODATA) {
        umask(saved_mask);
        return 68;
    }
    // Invalid ACLs.
    const LabAclEntry missing_mask[] = {
        {MINIOS_LAB_FS_ACL_USER_OBJ, 6, MINIOS_LAB_FS_ACL_SPECIAL_ID},
        {MINIOS_LAB_FS_ACL_USER, 4, MINIOS_LAB_FS_ACL_NAMED_USER_ID},
        {MINIOS_LAB_FS_ACL_GROUP_OBJ, 4, MINIOS_LAB_FS_ACL_SPECIAL_ID},
        {MINIOS_LAB_FS_ACL_OTHER, 0, MINIOS_LAB_FS_ACL_SPECIAL_ID},
    };
    encode_acl(missing_mask, 4, acl_buffer, acl_length);
    if (setxattr(MINIOS_LAB_FS_XATTR_FILE, MINIOS_LAB_FS_XATTR_ACL_ACCESS, acl_buffer, acl_length, 0) != -1 ||
        errno != EINVAL) {
        umask(saved_mask);
        return 44;
    }
    const LabAclEntry bad_order[] = {
        {MINIOS_LAB_FS_ACL_OTHER, 0, MINIOS_LAB_FS_ACL_SPECIAL_ID},
        {MINIOS_LAB_FS_ACL_USER_OBJ, 6, MINIOS_LAB_FS_ACL_SPECIAL_ID},
        {MINIOS_LAB_FS_ACL_GROUP_OBJ, 4, MINIOS_LAB_FS_ACL_SPECIAL_ID},
    };
    encode_acl(bad_order, 3, acl_buffer, acl_length);
    if (setxattr(MINIOS_LAB_FS_XATTR_FILE, MINIOS_LAB_FS_XATTR_ACL_ACCESS, acl_buffer, acl_length, 0) != -1 ||
        errno != EINVAL) {
        umask(saved_mask);
        return 45;
    }
    // Default ACL inheritance.
    (void)mkdir(MINIOS_LAB_FS_XATTR_INHERIT_DIR, 0777);
    const LabAclEntry default_entries[] = {
        {MINIOS_LAB_FS_ACL_USER_OBJ, 7, MINIOS_LAB_FS_ACL_SPECIAL_ID},
        {MINIOS_LAB_FS_ACL_USER, 5, MINIOS_LAB_FS_ACL_NAMED_USER_ID},
        {MINIOS_LAB_FS_ACL_GROUP_OBJ, 3, MINIOS_LAB_FS_ACL_SPECIAL_ID},
        {MINIOS_LAB_FS_ACL_MASK, 6, MINIOS_LAB_FS_ACL_SPECIAL_ID},
        {MINIOS_LAB_FS_ACL_OTHER, 1, MINIOS_LAB_FS_ACL_SPECIAL_ID},
    };
    uint8_t default_buffer[128]{};
    size_t default_length = 0;
    encode_acl(default_entries, sizeof(default_entries) / sizeof(default_entries[0]), default_buffer, default_length);
    if (setxattr(MINIOS_LAB_FS_XATTR_INHERIT_DIR, MINIOS_LAB_FS_XATTR_ACL_DEFAULT, default_buffer, default_length, 0) !=
        0) {
        umask(saved_mask);
        return 46;
    }
    const auto initial_plain_fd = open(MINIOS_LAB_FS_XATTR_PLAIN_FILE, O_CREAT | O_RDWR | O_TRUNC, 0666);
    if (initial_plain_fd < 0) {
        umask(saved_mask);
        return 47;
    }
    close(initial_plain_fd);
    if (setxattr(MINIOS_LAB_FS_XATTR_PLAIN_FILE, MINIOS_LAB_FS_XATTR_ACL_DEFAULT, default_buffer, default_length, 0) !=
            -1 ||
        errno != EACCES) {
        umask(saved_mask);
        return 47;
    }
    unlink(MINIOS_LAB_FS_XATTR_CHILD_FILE);
    unlink(MINIOS_LAB_FS_XATTR_CHILD_DIR);
    const auto child_fd = open(MINIOS_LAB_FS_XATTR_CHILD_FILE, O_CREAT | O_RDWR | O_TRUNC, 0666);
    if (child_fd < 0) {
        umask(saved_mask);
        return 48;
    }
    close(child_fd);
    const LabAclEntry expected_file_acl[] = {
        {MINIOS_LAB_FS_ACL_USER_OBJ, 6, MINIOS_LAB_FS_ACL_SPECIAL_ID},
        {MINIOS_LAB_FS_ACL_USER, 5, MINIOS_LAB_FS_ACL_NAMED_USER_ID},
        {MINIOS_LAB_FS_ACL_GROUP_OBJ, 3, MINIOS_LAB_FS_ACL_SPECIAL_ID},
        {MINIOS_LAB_FS_ACL_MASK, 6, MINIOS_LAB_FS_ACL_SPECIAL_ID},
        {MINIOS_LAB_FS_ACL_OTHER, 0, MINIOS_LAB_FS_ACL_SPECIAL_ID},
    };
    encode_acl(expected_file_acl, sizeof(expected_file_acl) / sizeof(expected_file_acl[0]), acl_buffer, acl_length);
    if (stat(MINIOS_LAB_FS_XATTR_CHILD_FILE, &info) != 0) {
        umask(saved_mask);
        return 49;
    }
    if ((info.st_mode & 0777) != 0660) {
        umask(saved_mask);
        return 49;
    }
    if (!xattr_matches(MINIOS_LAB_FS_XATTR_CHILD_FILE, MINIOS_LAB_FS_XATTR_ACL_ACCESS, acl_buffer, acl_length)) {
        umask(saved_mask);
        return 50;
    }
    if (mkdir(MINIOS_LAB_FS_XATTR_CHILD_DIR, 0777) != 0) {
        umask(saved_mask);
        return 51;
    }
    const LabAclEntry expected_dir_acl[] = {
        {MINIOS_LAB_FS_ACL_USER_OBJ, 7, MINIOS_LAB_FS_ACL_SPECIAL_ID},
        {MINIOS_LAB_FS_ACL_USER, 5, MINIOS_LAB_FS_ACL_NAMED_USER_ID},
        {MINIOS_LAB_FS_ACL_GROUP_OBJ, 3, MINIOS_LAB_FS_ACL_SPECIAL_ID},
        {MINIOS_LAB_FS_ACL_MASK, 6, MINIOS_LAB_FS_ACL_SPECIAL_ID},
        {MINIOS_LAB_FS_ACL_OTHER, 1, MINIOS_LAB_FS_ACL_SPECIAL_ID},
    };
    encode_acl(expected_dir_acl, sizeof(expected_dir_acl) / sizeof(expected_dir_acl[0]), acl_buffer, acl_length);
    if (stat(MINIOS_LAB_FS_XATTR_CHILD_DIR, &info) != 0) {
        umask(saved_mask);
        return 52;
    }
    if ((info.st_mode & 0777) != 0761) {
        umask(saved_mask);
        return 52;
    }
    if (!xattr_matches(MINIOS_LAB_FS_XATTR_CHILD_DIR, MINIOS_LAB_FS_XATTR_ACL_ACCESS, acl_buffer, acl_length) ||
        !xattr_matches(MINIOS_LAB_FS_XATTR_CHILD_DIR, MINIOS_LAB_FS_XATTR_ACL_DEFAULT, default_buffer,
                       default_length)) {
        umask(saved_mask);
        return 53;
    }
    if (removexattr(MINIOS_LAB_FS_XATTR_INHERIT_DIR, MINIOS_LAB_FS_XATTR_ACL_DEFAULT) != 0) {
        umask(saved_mask);
        return 54;
    }
    unlink(MINIOS_LAB_FS_XATTR_PLAIN_FILE);
    const auto plain_fd = open(MINIOS_LAB_FS_XATTR_PLAIN_FILE, O_CREAT | O_RDWR | O_TRUNC, 0666);
    if (plain_fd < 0) {
        umask(saved_mask);
        return 55;
    }
    close(plain_fd);
    if (stat(MINIOS_LAB_FS_XATTR_PLAIN_FILE, &info) != 0) {
        umask(saved_mask);
        return 56;
    }
    if ((info.st_mode & 0777) != 0644) {
        umask(saved_mask);
        return 56;
    }
    umask(saved_mask);
    // MiniFS xattr persistence path.
    constexpr char MINIOS_LAB_FS_XATTR_MINI_FILE[] = "/mnt/abi-xattr";
    unlink(MINIOS_LAB_FS_XATTR_MINI_FILE);
    const auto mini_fd = open(MINIOS_LAB_FS_XATTR_MINI_FILE, O_CREAT | O_RDWR | O_TRUNC, 0644);
    if (mini_fd < 0) {
        return 57;
    }
    close(mini_fd);
    if (setxattr(MINIOS_LAB_FS_XATTR_MINI_FILE, "user.mini", "mini", 4, 0) != 0) {
        return 58;
    }
    if (!xattr_matches(MINIOS_LAB_FS_XATTR_MINI_FILE, "user.mini", reinterpret_cast<const uint8_t*>("mini"), 4)) {
        return 59;
    }
    if (setxattr(MINIOS_LAB_FS_XATTR_MINI_FILE, MINIOS_LAB_FS_XATTR_ACL_ACCESS, acl_buffer, acl_length, 0) != 0) {
        return 60;
    }
    if (getxattr(MINIOS_LAB_FS_XATTR_MINI_FILE, MINIOS_LAB_FS_XATTR_ACL_ACCESS, nullptr, 0) !=
        static_cast<ssize_t>(acl_length)) {
        return 60;
    }
    if (removexattr(MINIOS_LAB_FS_XATTR_MINI_FILE, MINIOS_LAB_FS_XATTR_ACL_ACCESS) != 0) {
        return 61;
    }
    if (removexattr(MINIOS_LAB_FS_XATTR_MINI_FILE, "user.mini") != 0) {
        return 61;
    }
    if (!dynamic_xattr_roundtrip(MINIOS_LAB_FS_XATTR_MINI_FILE)) {
        return 69;
    }
    if (!dynamic_xattr_roundtrip(MINIOS_LAB_FS_XATTR_FILE)) {
        return 70;
    }
    if (unlink(MINIOS_LAB_FS_XATTR_MINI_FILE) != 0) {
        return 62;
    }
    return report("xattr-ok\n");
}

constexpr char MINIOS_LAB_FS_CAP_EXEC_PATH[] = "/tmp/abi/fs-capexec";
constexpr char MINIOS_LAB_FS_CAP_PRIV_PATH[] = "/tmp/abi/fs-capexec-priv";
constexpr char MINIOS_LAB_FS_CAP_SECRET_PATH[] = "/tmp/abi/fs-cap-secret";
constexpr uint32_t MINIOS_LAB_FS_CAP_NET_BIND_SERVICE = 1U << 10;
constexpr uint32_t MINIOS_LAB_FS_CAP_NET_BIND_SERVICE_INDEX = 10;
constexpr uint32_t MINIOS_LAB_FS_CAP_EFFECTIVE_MAGIC = 0x03000001U;
constexpr uint32_t MINIOS_LAB_FS_CAP_PLAIN_MAGIC = 0x03000000U;
constexpr uint32_t MINIOS_LAB_FS_CAP_V2_EFFECTIVE_MAGIC = 0x02000001U;
constexpr char MINIOS_LAB_FS_USERNS_FS_DIR[] = "/tmp/abi/userns-fs";
constexpr char MINIOS_LAB_FS_USERNS_FS_SECRET[] = "/tmp/abi/userns-fs/secret";
constexpr char MINIOS_LAB_FS_USERNS_FS_EXEC[] = "/tmp/abi/userns-fs/userns-exec";
constexpr char MINIOS_LAB_FS_USERNS_FS_ACL[] = "/tmp/abi/userns-fs/acl-target";
constexpr char MINIOS_LAB_FS_USERNS_FS_SECRET_TEXT[] = "userns-secret";
constexpr char MINIOS_LAB_FS_USERNS_OVL_LOWER[] = "/tmp/abi/userns-fs/ovl-lower";
constexpr char MINIOS_LAB_FS_USERNS_OVL_STORAGE[] = "/tmp/abi/userns-fs/ovl-storage";
constexpr char MINIOS_LAB_FS_USERNS_OVL_UPPER[] = "/tmp/abi/userns-fs/ovl-storage/upper";
constexpr char MINIOS_LAB_FS_USERNS_OVL_WORK[] = "/tmp/abi/userns-fs/ovl-storage/work";
constexpr char MINIOS_LAB_FS_USERNS_OVL_MERGED[] = "/tmp/abi/userns-fs/ovl-merged";
constexpr char MINIOS_LAB_FS_USERNS_OVL_LOWER_META[] = "/tmp/abi/userns-fs/ovl-lower/meta";
constexpr char MINIOS_LAB_FS_USERNS_OVL_MERGED_META[] = "/tmp/abi/userns-fs/ovl-merged/meta";
constexpr char MINIOS_LAB_FS_USERNS_OVL_META_TEXT[] = "lower-meta";
constexpr char MINIOS_LAB_FS_USERNS_OVL_LOWER_COPY[] = "/tmp/abi/userns-fs/ovl-lower/copy";
constexpr char MINIOS_LAB_FS_USERNS_OVL_MERGED_COPY[] = "/tmp/abi/userns-fs/ovl-merged/copy";
constexpr char MINIOS_LAB_FS_USERNS_OVL_UPPER_COPY[] = "/tmp/abi/userns-fs/ovl-storage/upper/copy";
constexpr char MINIOS_LAB_FS_USERNS_OVL_COPY_LOWER_TEXT[] = "copy-lower";
constexpr char MINIOS_LAB_FS_USERNS_OVL_COPY_UPPER_TEXT[] = "copy-upper";
constexpr char MINIOS_LAB_FS_USERNS_OVL_MERGED_ACL[] = "/tmp/abi/userns-fs/ovl-merged/acl";
constexpr char MINIOS_LAB_FS_USERNS_OVL_UPPER_ACL[] = "/tmp/abi/userns-fs/ovl-storage/upper/acl";
constexpr char MINIOS_LAB_FS_USERNS_OVL_LOWER_ACL[] = "/tmp/abi/userns-fs/ovl-lower/lower-acl";
constexpr char MINIOS_LAB_FS_USERNS_OVL_MERGED_LOWER_ACL[] = "/tmp/abi/userns-fs/ovl-merged/lower-acl";
constexpr char MINIOS_LAB_FS_USERNS_OVL_MERGED_EXEC[] = "/tmp/abi/userns-fs/ovl-merged/userns-exec";
constexpr char MINIOS_LAB_FS_USERNS_OVL_LOWER_EXEC[] = "/tmp/abi/userns-fs/ovl-lower/userns-lexec";
constexpr char MINIOS_LAB_FS_USERNS_OVL_MERGED_LOWER_EXEC[] = "/tmp/abi/userns-fs/ovl-merged/userns-lexec";
constexpr char MINIOS_LAB_FS_USERNS_OVL_NOTE_NAME[] = "user.note";
constexpr char MINIOS_LAB_FS_USERNS_OVL_NOTE_TEXT[] = "note-value";
constexpr char MINIOS_LAB_FS_USERNS_OVL_LARGE_NAME[] = "user.large";
constexpr size_t MINIOS_LAB_FS_USERNS_OVL_LARGE_BYTES = 8192;
constexpr char MINIOS_LAB_FS_USERNS_OVL_MULTI_LOWER1[] = "/tmp/abi/userns-fs/ovl-lower";
constexpr char MINIOS_LAB_FS_USERNS_OVL_MULTI_LOWER2[] = "/tmp/abi/userns-fs/ovl-lower2";
constexpr char MINIOS_LAB_FS_USERNS_OVL_MULTI_LOWER3[] = "/tmp/abi/userns-fs/ovl-lower3";
constexpr char MINIOS_LAB_FS_USERNS_OVL_MULTI_UPPER_ROOT[] = "/tmp/abi/userns-fs/ovl-storage/multi-upper";
constexpr char MINIOS_LAB_FS_USERNS_OVL_MULTI_WORK_ROOT[] = "/tmp/abi/userns-fs/ovl-storage/multi-work";
constexpr char MINIOS_LAB_FS_USERNS_OVL_MULTI_MERGED[] = "/tmp/abi/userns-fs/ovl-multi";
constexpr char MINIOS_LAB_FS_USERNS_OVL_MULTI_MERGED_DIR[] = "/tmp/abi/userns-fs/ovl-multi/multi";
constexpr char MINIOS_LAB_FS_USERNS_OVL_MULTI_MERGED_SUBDIR[] = "/tmp/abi/userns-fs/ovl-multi/multi/dir";
constexpr char MINIOS_LAB_FS_USERNS_OVL_MULTI_MERGED_SHARED[] = "/tmp/abi/userns-fs/ovl-multi/multi/shared";
constexpr char MINIOS_LAB_FS_USERNS_OVL_MULTI_MERGED_ONLY1[] = "/tmp/abi/userns-fs/ovl-multi/multi/only1";
constexpr char MINIOS_LAB_FS_USERNS_OVL_MULTI_MERGED_ONLY2[] = "/tmp/abi/userns-fs/ovl-multi/multi/only2";
constexpr char MINIOS_LAB_FS_USERNS_OVL_MULTI_MERGED_ONLY3[] = "/tmp/abi/userns-fs/ovl-multi/multi/only3";
constexpr char MINIOS_LAB_FS_USERNS_OVL_MULTI_MERGED_NEW[] = "/tmp/abi/userns-fs/ovl-multi/multi/new";
constexpr char MINIOS_LAB_FS_USERNS_OVL_MULTI_UPPER_ONLY2[] = "/tmp/abi/userns-fs/ovl-storage/multi-upper/multi/only2";
constexpr char MINIOS_LAB_FS_USERNS_OVL_MULTI_UPPER_NEW[] = "/tmp/abi/userns-fs/ovl-storage/multi-upper/multi/new";
constexpr char MINIOS_LAB_FS_USERNS_OVL_MULTI_MERGED_DIR_B[] = "/tmp/abi/userns-fs/ovl-multi/multi/dir/b";
constexpr char MINIOS_LAB_FS_USERNS_OVL_MULTI_MERGED_DIR_C[] = "/tmp/abi/userns-fs/ovl-multi/multi/dir/c";
constexpr char MINIOS_LAB_FS_USERNS_OVL_MULTI_MERGED_DIR_D[] = "/tmp/abi/userns-fs/ovl-multi/multi/dir/d";
constexpr char MINIOS_LAB_FS_USERNS_OVL_MULTI_SHARED1[] = "shared-one";
constexpr char MINIOS_LAB_FS_USERNS_OVL_MULTI_SHARED2[] = "shared-two";
constexpr char MINIOS_LAB_FS_USERNS_OVL_MULTI_SHARED3[] = "shared-three";
constexpr char MINIOS_LAB_FS_USERNS_OVL_MULTI_ONLY1_TEXT[] = "only-one";
constexpr char MINIOS_LAB_FS_USERNS_OVL_MULTI_ONLY2_TEXT[] = "only-two";
constexpr char MINIOS_LAB_FS_USERNS_OVL_MULTI_ONLY3_TEXT[] = "only-three";
constexpr char MINIOS_LAB_FS_USERNS_OVL_MULTI_COPY_TEXT[] = "upper-two";
constexpr char MINIOS_LAB_FS_USERNS_OVL_MULTI_NEW_TEXT[] = "new-upper";
constexpr char MINIOS_LAB_FS_USERNS_OVL_MULTI_B_TEXT[] = "b-one";
constexpr char MINIOS_LAB_FS_USERNS_OVL_MULTI_C2_TEXT[] = "c-two";
constexpr char MINIOS_LAB_FS_USERNS_OVL_MULTI_C3_TEXT[] = "c-three";
constexpr char MINIOS_LAB_FS_USERNS_OVL_MULTI_D_TEXT[] = "d-three";
constexpr char MINIOS_LAB_FS_USERNS_OVL_MULTI_REBORN_TEXT[] = "shared-reborn";
constexpr char MINIOS_LAB_FS_USERNS_OVL_MULTI_OPAQUE_LOWER_ONLY[] = "opaque-lower-hidden";
constexpr char MINIOS_LAB_FS_USERNS_OVL_MULTI_OPAQUE_UPPER_ONLY[] = "opaque-upper-visible";
constexpr char MINIOS_LAB_FS_USERNS_OVL_MULTI_OPAQUE_XATTR[] = "user.overlay.opaque";
constexpr char MINIOS_LAB_FS_OVL_ADV_BASE[] = "/tmp/abi/ovl-adv";
constexpr char MINIOS_LAB_FS_OVL_ADV_LOWER[] = "/tmp/abi/ovl-adv/lower";
constexpr char MINIOS_LAB_FS_OVL_ADV_STORAGE[] = "/tmp/abi/ovl-adv/storage";
constexpr char MINIOS_LAB_FS_OVL_ADV_REDIR_LOWER_DIR[] = "/tmp/abi/ovl-adv/lower/redir";
constexpr char MINIOS_LAB_FS_OVL_ADV_REDIR_LOWER_SUB[] = "/tmp/abi/ovl-adv/lower/redir/sub";
constexpr char MINIOS_LAB_FS_OVL_ADV_REDIR_UPPER[] = "/tmp/abi/ovl-adv/storage/redir-upper";
constexpr char MINIOS_LAB_FS_OVL_ADV_REDIR_WORK[] = "/tmp/abi/ovl-adv/storage/redir-work";
constexpr char MINIOS_LAB_FS_OVL_ADV_REDIR_MERGED[] = "/tmp/abi/ovl-adv/redir-merged";
constexpr char MINIOS_LAB_FS_OVL_ADV_REDIR_OLD[] = "/tmp/abi/ovl-adv/redir-merged/redir";
constexpr char MINIOS_LAB_FS_OVL_ADV_REDIR_MOVED[] = "/tmp/abi/ovl-adv/redir-merged/moved";
constexpr char MINIOS_LAB_FS_OVL_ADV_REDIR_MOVED_FILE[] = "/tmp/abi/ovl-adv/redir-merged/moved/file";
constexpr char MINIOS_LAB_FS_OVL_ADV_REDIR_MOVED_NESTED[] = "/tmp/abi/ovl-adv/redir-merged/moved/sub/nested";
constexpr char MINIOS_LAB_FS_OVL_ADV_REDIR_UPPER_MOVED[] = "/tmp/abi/ovl-adv/storage/redir-upper/moved";
constexpr char MINIOS_LAB_FS_OVL_ADV_REDIR_XATTR[] = "trusted.overlay.redirect";
constexpr char MINIOS_LAB_FS_OVL_ADV_REDIR_FILE_TEXT[] = "redirect-lower";
constexpr char MINIOS_LAB_FS_OVL_ADV_REDIR_NESTED_TEXT[] = "redirect-nested";
constexpr char MINIOS_LAB_FS_OVL_ADV_REDIR_VALUE[] = "redir";
constexpr char MINIOS_LAB_FS_OVL_ADV_META_LOWER_FILE[] = "/tmp/abi/ovl-adv/lower/meta-file";
constexpr char MINIOS_LAB_FS_OVL_ADV_META_UPPER[] = "/tmp/abi/ovl-adv/storage/meta-upper";
constexpr char MINIOS_LAB_FS_OVL_ADV_META_WORK[] = "/tmp/abi/ovl-adv/storage/meta-work";
constexpr char MINIOS_LAB_FS_OVL_ADV_META_MERGED[] = "/tmp/abi/ovl-adv/meta-merged";
constexpr char MINIOS_LAB_FS_OVL_ADV_META_MERGED_FILE[] = "/tmp/abi/ovl-adv/meta-merged/meta-file";
constexpr char MINIOS_LAB_FS_OVL_ADV_META_UPPER_FILE[] = "/tmp/abi/ovl-adv/storage/meta-upper/meta-file";
constexpr char MINIOS_LAB_FS_OVL_ADV_META_XATTR[] = "trusted.overlay.metacopy";
constexpr char MINIOS_LAB_FS_OVL_ADV_META_LOWER_TEXT[] = "metacopy-lower-data";
constexpr char MINIOS_LAB_FS_OVL_ADV_META_UPDATED_TEXT[] = "metacopy-updated";
constexpr char MINIOS_LAB_FS_OVL_ADV_DATA_NORMAL[] = "/tmp/abi/ovl-adv/lower/data-normal";
constexpr char MINIOS_LAB_FS_OVL_ADV_DATA_ONLY[] = "/tmp/abi/ovl-adv/lower/data-only";
constexpr char MINIOS_LAB_FS_OVL_ADV_DATA_UPPER[] = "/tmp/abi/ovl-adv/storage/data-upper";
constexpr char MINIOS_LAB_FS_OVL_ADV_DATA_WORK[] = "/tmp/abi/ovl-adv/storage/data-work";
constexpr char MINIOS_LAB_FS_OVL_ADV_DATA_MERGED[] = "/tmp/abi/ovl-adv/data-merged";
constexpr char MINIOS_LAB_FS_OVL_ADV_DATA_NORMAL_FILE[] = "/tmp/abi/ovl-adv/lower/data-normal/normal-file";
constexpr char MINIOS_LAB_FS_OVL_ADV_DATA_ONLY_FILE[] = "/tmp/abi/ovl-adv/lower/data-only/payload";
constexpr char MINIOS_LAB_FS_OVL_ADV_DATA_NORMAL_REDIRECTED[] = "/tmp/abi/ovl-adv/lower/data-normal/redirected";
constexpr char MINIOS_LAB_FS_OVL_ADV_DATA_MERGED_REDIRECTED[] = "/tmp/abi/ovl-adv/data-merged/redirected";
constexpr char MINIOS_LAB_FS_OVL_ADV_DATA_MERGED_PAYLOAD[] = "/tmp/abi/ovl-adv/data-merged/payload";
constexpr char MINIOS_LAB_FS_OVL_ADV_DATA_MERGED_NORMAL[] = "/tmp/abi/ovl-adv/data-merged/normal-file";
constexpr char MINIOS_LAB_FS_OVL_ADV_DATA_NORMAL_TEXT[] = "normal-lower-data";
constexpr char MINIOS_LAB_FS_OVL_ADV_DATA_ONLY_TEXT[] = "data-only-payload";
constexpr char MINIOS_LAB_FS_OVL_ADV_DATA_REDIRECT_VALUE[] = "/payload";
constexpr char MINIOS_LAB_FS_OVL_ADV_VERITY_LOWER_FILE[] = "/tmp/abi/ovl-adv/lower/verity-require-file";
constexpr char MINIOS_LAB_FS_OVL_ADV_VERITY_UPPER[] = "/tmp/abi/ovl-adv/storage/verity-require-upper";
constexpr char MINIOS_LAB_FS_OVL_ADV_VERITY_WORK[] = "/tmp/abi/ovl-adv/storage/verity-require-work";
constexpr char MINIOS_LAB_FS_OVL_ADV_VERITY_MERGED[] = "/tmp/abi/ovl-adv/verity-require-merged";
constexpr char MINIOS_LAB_FS_OVL_ADV_VERITY_MERGED_FILE[] =
    "/tmp/abi/ovl-adv/verity-require-merged/verity-require-file";
constexpr char MINIOS_LAB_FS_OVL_ADV_VERITY_UPPER_FILE[] =
    "/tmp/abi/ovl-adv/storage/verity-require-upper/verity-require-file";
constexpr char MINIOS_LAB_FS_OVL_ADV_VERITY_LOWER_TEXT[] = "verity-require-data";
constexpr char MINIOS_LAB_FS_OVL_ADV_VERITY_ON_LOWER_FILE[] = "/tmp/abi/ovl-adv/lower/verity-on-file";
constexpr char MINIOS_LAB_FS_OVL_ADV_VERITY_ON_UPPER[] = "/tmp/abi/ovl-adv/storage/verity-on-upper";
constexpr char MINIOS_LAB_FS_OVL_ADV_VERITY_ON_WORK[] = "/tmp/abi/ovl-adv/storage/verity-on-work";
constexpr char MINIOS_LAB_FS_OVL_ADV_VERITY_ON_MERGED[] = "/tmp/abi/ovl-adv/verity-on-merged";
constexpr char MINIOS_LAB_FS_OVL_ADV_VERITY_ON_MERGED_FILE[] = "/tmp/abi/ovl-adv/verity-on-merged/verity-on-file";
constexpr char MINIOS_LAB_FS_OVL_ADV_VERITY_ON_UPPER_FILE[] = "/tmp/abi/ovl-adv/storage/verity-on-upper/verity-on-file";
constexpr char MINIOS_LAB_FS_OVL_ADV_VERITY_ON_LOWER_TEXT[] = "verity-on-data";
constexpr uint8_t MINIOS_LAB_FS_OVL_ADV_VERITY_BAD_VERSION = 1;
constexpr char MINIOS_LAB_FS_OVL_ADV_INDEX_LOWER_FILE[] = "/tmp/abi/ovl-adv/lower/index-lower-file";
constexpr char MINIOS_LAB_FS_OVL_ADV_INDEX_LOWER_DIR[] = "/tmp/abi/ovl-adv/lower/index-lower-dir";
constexpr char MINIOS_LAB_FS_OVL_ADV_INDEX_LOWER_TEXT[] = "index-lower-data";
constexpr char MINIOS_LAB_FS_OVL_ADV_INDEX_UPPER[] = "/tmp/abi/ovl-adv/storage/index-upper";
constexpr char MINIOS_LAB_FS_OVL_ADV_INDEX_WORK[] = "/tmp/abi/ovl-adv/storage/index-work";
constexpr char MINIOS_LAB_FS_OVL_ADV_INDEX_MERGED[] = "/tmp/abi/ovl-adv/index-merged";
constexpr char MINIOS_LAB_FS_OVL_ADV_INDEX_WORK_INDEX[] = "/tmp/abi/ovl-adv/storage/index-work/index";
constexpr char MINIOS_LAB_FS_OVL_ADV_INDEX_UPPER_FILE[] = "/tmp/abi/ovl-adv/storage/index-upper/index-lower-file";
constexpr char MINIOS_LAB_FS_OVL_ADV_INDEX_UPPER_DIR[] = "/tmp/abi/ovl-adv/storage/index-upper/index-lower-dir";
constexpr char MINIOS_LAB_FS_OVL_ADV_INDEX_MERGED_FILE[] = "/tmp/abi/ovl-adv/index-merged/index-lower-file";
constexpr char MINIOS_LAB_FS_OVL_ADV_INDEX_MERGED_DIR[] = "/tmp/abi/ovl-adv/index-merged/index-lower-dir";
constexpr char MINIOS_LAB_FS_OVL_ADV_EXPORT_LOWER_FILE[] = "/tmp/abi/ovl-adv/lower/export-file";
constexpr char MINIOS_LAB_FS_OVL_ADV_EXPORT_LOWER_DIR[] = "/tmp/abi/ovl-adv/lower/export-dir";
constexpr char MINIOS_LAB_FS_OVL_ADV_EXPORT_LOWER_TEXT[] = "export-lower-data";
constexpr char MINIOS_LAB_FS_OVL_ADV_EXPORT_UPDATED_TEXT[] = "export-updated-data";
constexpr char MINIOS_LAB_FS_OVL_ADV_EXPORT_UPPER[] = "/tmp/abi/ovl-adv/storage/export-upper";
constexpr char MINIOS_LAB_FS_OVL_ADV_EXPORT_WORK[] = "/tmp/abi/ovl-adv/storage/export-work";
constexpr char MINIOS_LAB_FS_OVL_ADV_EXPORT_MERGED[] = "/tmp/abi/ovl-adv/export-merged";
constexpr char MINIOS_LAB_FS_OVL_ADV_EXPORT_WORK_INDEX[] = "/tmp/abi/ovl-adv/storage/export-work/index";
constexpr char MINIOS_LAB_FS_OVL_ADV_EXPORT_UPPER_FILE[] = "/tmp/abi/ovl-adv/storage/export-upper/export-file";
constexpr char MINIOS_LAB_FS_OVL_ADV_EXPORT_MERGED_FILE[] = "/tmp/abi/ovl-adv/export-merged/export-file";
constexpr char MINIOS_LAB_FS_OVL_ADV_EXPORT_MERGED_DIR[] = "/tmp/abi/ovl-adv/export-merged/export-dir";
constexpr char MINIOS_LAB_FS_OVL_ADV_EXPORT_VERITY_LOWER_FILE[] = "/tmp/abi/ovl-adv/lower/export-verity-file";
constexpr char MINIOS_LAB_FS_OVL_ADV_EXPORT_VERITY_LOWER_TEXT[] = "export-verity-data";
constexpr char MINIOS_LAB_FS_OVL_ADV_EXPORT_VERITY_UPPER[] = "/tmp/abi/ovl-adv/storage/export-verity-upper";
constexpr char MINIOS_LAB_FS_OVL_ADV_EXPORT_VERITY_WORK[] = "/tmp/abi/ovl-adv/storage/export-verity-work";
constexpr char MINIOS_LAB_FS_OVL_ADV_EXPORT_VERITY_WORK_INDEX[] = "/tmp/abi/ovl-adv/storage/export-verity-work/index";
constexpr char MINIOS_LAB_FS_OVL_ADV_EXPORT_VERITY_MERGED[] = "/tmp/abi/ovl-adv/export-verity-merged";
constexpr char MINIOS_LAB_FS_OVL_ADV_EXPORT_VERITY_MERGED_FILE[] =
    "/tmp/abi/ovl-adv/export-verity-merged/export-verity-file";
constexpr char MINIOS_LAB_FS_OVL_ADV_EXPORT_VERITY_UPPER_FILE[] =
    "/tmp/abi/ovl-adv/storage/export-verity-upper/export-verity-file";
constexpr char MINIOS_LAB_FS_OVL_ADV_ORIGIN_XATTR[] = "trusted.overlay.origin";
constexpr char MINIOS_LAB_FS_OVL_ADV_UPPER_XATTR[] = "trusted.overlay.upper";
constexpr char MINIOS_LAB_FS_OVL_ADV_UUID_XATTR[] = "trusted.overlay.uuid";
constexpr char MINIOS_LAB_FS_OVL_ADV_OPT_UUID_LOWER_FILE[] = "/tmp/abi/ovl-adv/lower/option-uuid-file";
constexpr char MINIOS_LAB_FS_OVL_ADV_OPT_UUID_LOWER_TEXT[] = "option-uuid-data";
constexpr char MINIOS_LAB_FS_OVL_ADV_OPT_UUID_UPPER[] = "/tmp/abi/ovl-adv/storage/option-uuid-upper";
constexpr char MINIOS_LAB_FS_OVL_ADV_OPT_UUID_WORK[] = "/tmp/abi/ovl-adv/storage/option-uuid-work";
constexpr char MINIOS_LAB_FS_OVL_ADV_OPT_UUID_MERGED[] = "/tmp/abi/ovl-adv/option-uuid-merged";
constexpr char MINIOS_LAB_FS_OVL_ADV_OPT_UUID_MERGED_FILE[] = "/tmp/abi/ovl-adv/option-uuid-merged/option-uuid-file";
constexpr char MINIOS_LAB_FS_OVL_ADV_OPT_UUID_UPPER_FILE[] =
    "/tmp/abi/ovl-adv/storage/option-uuid-upper/option-uuid-file";
constexpr char MINIOS_LAB_FS_OVL_ADV_OPT_UUID_OFF_UPPER[] = "/tmp/abi/ovl-adv/storage/option-uuid-off-upper";
constexpr char MINIOS_LAB_FS_OVL_ADV_OPT_UUID_OFF_WORK[] = "/tmp/abi/ovl-adv/storage/option-uuid-off-work";
constexpr char MINIOS_LAB_FS_OVL_ADV_OPT_UUID_OFF_MERGED[] = "/tmp/abi/ovl-adv/option-uuid-off-merged";
constexpr char MINIOS_LAB_FS_OVL_ADV_OPT_UUID_NULL_UPPER[] = "/tmp/abi/ovl-adv/storage/option-uuid-null-upper";
constexpr char MINIOS_LAB_FS_OVL_ADV_OPT_UUID_NULL_WORK[] = "/tmp/abi/ovl-adv/storage/option-uuid-null-work";
constexpr char MINIOS_LAB_FS_OVL_ADV_OPT_UUID_NULL_MERGED[] = "/tmp/abi/ovl-adv/option-uuid-null-merged";
constexpr char MINIOS_LAB_FS_OVL_ADV_OPT_UUID_AUTO_UPPER[] = "/tmp/abi/ovl-adv/storage/option-uuid-auto-upper";
constexpr char MINIOS_LAB_FS_OVL_ADV_OPT_UUID_AUTO_WORK[] = "/tmp/abi/ovl-adv/storage/option-uuid-auto-work";
constexpr char MINIOS_LAB_FS_OVL_ADV_OPT_UUID_AUTO_MERGED[] = "/tmp/abi/ovl-adv/option-uuid-auto-merged";
constexpr char MINIOS_LAB_FS_OVL_ADV_OPT_XINO_LOWER2[] = "/tmp/abi/ovl-adv/lower2";
constexpr char MINIOS_LAB_FS_OVL_ADV_OPT_XINO_ONE_FILE[] = "/tmp/abi/ovl-adv/lower/xino-one";
constexpr char MINIOS_LAB_FS_OVL_ADV_OPT_XINO_TWO_FILE[] = "/tmp/abi/ovl-adv/lower2/xino-two";
constexpr char MINIOS_LAB_FS_OVL_ADV_OPT_XINO_ONE_DIR[] = "/tmp/abi/ovl-adv/lower/xino-one-dir";
constexpr char MINIOS_LAB_FS_OVL_ADV_OPT_XINO_TWO_DIR[] = "/tmp/abi/ovl-adv/lower2/xino-two-dir";
constexpr char MINIOS_LAB_FS_OVL_ADV_OPT_XINO_ONE_TEXT[] = "xino-one-data";
constexpr char MINIOS_LAB_FS_OVL_ADV_OPT_XINO_TWO_TEXT[] = "xino-two-data";
constexpr char MINIOS_LAB_FS_OVL_ADV_OPT_XINO_OFF_UPPER[] = "/tmp/abi/ovl-adv/storage/option-xino-off-upper";
constexpr char MINIOS_LAB_FS_OVL_ADV_OPT_XINO_OFF_WORK[] = "/tmp/abi/ovl-adv/storage/option-xino-off-work";
constexpr char MINIOS_LAB_FS_OVL_ADV_OPT_XINO_OFF_MERGED[] = "/tmp/abi/ovl-adv/option-xino-off-merged";
constexpr char MINIOS_LAB_FS_OVL_ADV_OPT_XINO_ON_UPPER[] = "/tmp/abi/ovl-adv/storage/option-xino-on-upper";
constexpr char MINIOS_LAB_FS_OVL_ADV_OPT_XINO_ON_WORK[] = "/tmp/abi/ovl-adv/storage/option-xino-on-work";
constexpr char MINIOS_LAB_FS_OVL_ADV_OPT_XINO_ON_MERGED[] = "/tmp/abi/ovl-adv/option-xino-on-merged";
constexpr char MINIOS_LAB_FS_OVL_ADV_OPT_XINO_AUTO_UPPER[] = "/tmp/abi/ovl-adv/storage/option-xino-auto-upper";
constexpr char MINIOS_LAB_FS_OVL_ADV_OPT_XINO_AUTO_WORK[] = "/tmp/abi/ovl-adv/storage/option-xino-auto-work";
constexpr char MINIOS_LAB_FS_OVL_ADV_OPT_XINO_AUTO_MERGED[] = "/tmp/abi/ovl-adv/option-xino-auto-merged";
constexpr char MINIOS_LAB_FS_OVL_ADV_OPT_XINO_ONE_MERGED[] = "/tmp/abi/ovl-adv/option-xino-on-merged/xino-one";
constexpr char MINIOS_LAB_FS_OVL_ADV_OPT_XINO_TWO_MERGED[] = "/tmp/abi/ovl-adv/option-xino-on-merged/xino-two";
constexpr char MINIOS_LAB_FS_OVL_ADV_OPT_XINO_ONE_OFF_MERGED[] = "/tmp/abi/ovl-adv/option-xino-off-merged/xino-one";
constexpr char MINIOS_LAB_FS_OVL_ADV_OPT_XINO_TWO_OFF_MERGED[] = "/tmp/abi/ovl-adv/option-xino-off-merged/xino-two";
constexpr char MINIOS_LAB_FS_OVL_ADV_OPT_XINO_ONE_DIR_OFF_MERGED[] =
    "/tmp/abi/ovl-adv/option-xino-off-merged/xino-one-dir";
constexpr char MINIOS_LAB_FS_OVL_ADV_OPT_XINO_TWO_DIR_OFF_MERGED[] =
    "/tmp/abi/ovl-adv/option-xino-off-merged/xino-two-dir";
constexpr char MINIOS_LAB_FS_OVL_ADV_OPT_XINO_ONE_DIR_ON_MERGED[] =
    "/tmp/abi/ovl-adv/option-xino-on-merged/xino-one-dir";
constexpr char MINIOS_LAB_FS_OVL_ADV_OPT_XINO_TWO_DIR_ON_MERGED[] =
    "/tmp/abi/ovl-adv/option-xino-on-merged/xino-two-dir";
constexpr char MINIOS_LAB_FS_OVL_ADV_OPT_XINO_ONE_AUTO_MERGED[] = "/tmp/abi/ovl-adv/option-xino-auto-merged/xino-one";
constexpr char MINIOS_LAB_FS_OVL_ADV_OPT_XINO_TWO_AUTO_MERGED[] = "/tmp/abi/ovl-adv/option-xino-auto-merged/xino-two";
constexpr char MINIOS_LAB_FS_OVL_ADV_OPT_XINO_ONE_DIR_AUTO_MERGED[] =
    "/tmp/abi/ovl-adv/option-xino-auto-merged/xino-one-dir";
constexpr char MINIOS_LAB_FS_OVL_ADV_OPT_XINO_TWO_DIR_AUTO_MERGED[] =
    "/tmp/abi/ovl-adv/option-xino-auto-merged/xino-two-dir";
constexpr char MINIOS_LAB_FS_OVL_ADV_OPT_VOLATILE_LOWER_FILE[] = "/tmp/abi/ovl-adv/lower/option-volatile-file";
constexpr char MINIOS_LAB_FS_OVL_ADV_OPT_VOLATILE_LOWER_TEXT[] = "option-volatile-data";
constexpr char MINIOS_LAB_FS_OVL_ADV_OPT_VOLATILE_UPDATED_TEXT[] = "option-volatile-updated";
constexpr char MINIOS_LAB_FS_OVL_ADV_OPT_VOLATILE_UPPER[] = "/tmp/abi/ovl-adv/storage/option-volatile-upper";
constexpr char MINIOS_LAB_FS_OVL_ADV_OPT_VOLATILE_WORK[] = "/tmp/abi/ovl-adv/storage/option-volatile-work";
constexpr char MINIOS_LAB_FS_OVL_ADV_OPT_VOLATILE_MERGED[] = "/tmp/abi/ovl-adv/option-volatile-merged";
constexpr char MINIOS_LAB_FS_OVL_ADV_OPT_VOLATILE_MERGED_FILE[] =
    "/tmp/abi/ovl-adv/option-volatile-merged/option-volatile-file";
constexpr char MINIOS_LAB_FS_OVL_ADV_OPT_VOLATILE_UPPER_FILE[] =
    "/tmp/abi/ovl-adv/storage/option-volatile-upper/option-volatile-file";
constexpr char MINIOS_LAB_FS_OVL_ADV_OPT_VOLATILE_DIR[] =
    "/tmp/abi/ovl-adv/storage/option-volatile-work/work/incompat/volatile";
constexpr char MINIOS_LAB_FS_OVL_ADV_OPT_VOLATILE_MARKER[] =
    "/tmp/abi/ovl-adv/storage/option-volatile-work/work/incompat/volatile/dirty";
constexpr char MINIOS_LAB_FS_OVL_ADV_OPT_WORK_CLEAN_UPPER[] = "/tmp/abi/ovl-adv/storage/option-work-clean-upper";
constexpr char MINIOS_LAB_FS_OVL_ADV_OPT_WORK_CLEAN_WORK[] = "/tmp/abi/ovl-adv/storage/option-work-clean-work";
constexpr char MINIOS_LAB_FS_OVL_ADV_OPT_WORK_CLEAN_MERGED[] = "/tmp/abi/ovl-adv/option-work-clean-merged";
constexpr char MINIOS_LAB_FS_OVL_ADV_OPT_WORK_CLEAN_TREE[] = "/tmp/abi/ovl-adv/storage/option-work-clean-work/work";
constexpr char MINIOS_LAB_FS_OVL_ADV_OPT_WORK_CLEAN_STALE[] =
    "/tmp/abi/ovl-adv/storage/option-work-clean-work/work/stale";
constexpr char MINIOS_LAB_FS_OVL_ADV_OPT_WORK_CLEAN_DIR[] =
    "/tmp/abi/ovl-adv/storage/option-work-clean-work/work/stale-dir";
constexpr char MINIOS_LAB_FS_OVL_ADV_OPT_WORK_CLEAN_NESTED[] =
    "/tmp/abi/ovl-adv/storage/option-work-clean-work/work/stale-dir/nested";
constexpr char MINIOS_LAB_FS_OVL_ADV_OPT_WORK_CLEAN_INCOMPAT[] =
    "/tmp/abi/ovl-adv/storage/option-work-clean-work/work/incompat";
constexpr char MINIOS_LAB_FS_OVL_ADV_OPT_WORK_CLEAN_INCOMPAT_VOLATILE[] =
    "/tmp/abi/ovl-adv/storage/option-work-clean-work/work/incompat/volatile";
constexpr uint64_t MINIOS_LAB_FS_OVL_ADV_OPT_XINO_LOW_MASK = (1ULL << 61) - 1;
constexpr uint64_t MINIOS_LAB_FS_OVL_ADV_OPT_XINO_HIGH_SHIFT = 62;
constexpr char MINIOS_LAB_FS_OVL_ADV_PLUS_ONE_DIR[] = "/tmp/abi/ovl-adv/lower/plus-one";
constexpr char MINIOS_LAB_FS_OVL_ADV_PLUS_ONE_FILE[] = "/tmp/abi/ovl-adv/lower/plus-one/one";
constexpr char MINIOS_LAB_FS_OVL_ADV_PLUS_ONE_DUP[] = "/tmp/abi/ovl-adv/lower/plus-one/dup";
constexpr char MINIOS_LAB_FS_OVL_ADV_PLUS_META[] = "/tmp/abi/ovl-adv/lower/plus-one/meta";
constexpr char MINIOS_LAB_FS_OVL_ADV_PLUS_ONE_TEXT[] = "plus-one-data";
constexpr char MINIOS_LAB_FS_OVL_ADV_PLUS_TOP_TEXT[] = "plus-top-dup";
constexpr char MINIOS_LAB_FS_OVL_ADV_PLUS_TWO_DIR[] = "/tmp/abi/ovl-adv/lower/plus-two";
constexpr char MINIOS_LAB_FS_OVL_ADV_PLUS_TWO_FILE[] = "/tmp/abi/ovl-adv/lower/plus-two/two";
constexpr char MINIOS_LAB_FS_OVL_ADV_PLUS_TWO_DUP[] = "/tmp/abi/ovl-adv/lower/plus-two/dup";
constexpr char MINIOS_LAB_FS_OVL_ADV_PLUS_TWO_TEXT[] = "plus-two-data";
constexpr char MINIOS_LAB_FS_OVL_ADV_PLUS_SECOND_TEXT[] = "plus-second-dup";
constexpr char MINIOS_LAB_FS_OVL_ADV_PLUS_DATA_DIR[] = "/tmp/abi/ovl-adv/lower/plus-data";
constexpr char MINIOS_LAB_FS_OVL_ADV_PLUS_DATA_FILE[] = "/tmp/abi/ovl-adv/lower/plus-data/payload";
constexpr char MINIOS_LAB_FS_OVL_ADV_PLUS_DATA_TEXT[] = "plus-data-payload";
constexpr char MINIOS_LAB_FS_OVL_ADV_PLUS_UPPER[] = "/tmp/abi/ovl-adv/storage/plus-upper";
constexpr char MINIOS_LAB_FS_OVL_ADV_PLUS_WORK[] = "/tmp/abi/ovl-adv/storage/plus-work";
constexpr char MINIOS_LAB_FS_OVL_ADV_PLUS_MERGED[] = "/tmp/abi/ovl-adv/plus-merged";
constexpr char MINIOS_LAB_FS_OVL_ADV_PLUS_MERGED_ONE[] = "/tmp/abi/ovl-adv/plus-merged/one";
constexpr char MINIOS_LAB_FS_OVL_ADV_PLUS_MERGED_TWO[] = "/tmp/abi/ovl-adv/plus-merged/two";
constexpr char MINIOS_LAB_FS_OVL_ADV_PLUS_MERGED_DUP[] = "/tmp/abi/ovl-adv/plus-merged/dup";
constexpr char MINIOS_LAB_FS_OVL_ADV_PLUS_MERGED_META[] = "/tmp/abi/ovl-adv/plus-merged/meta";
constexpr char MINIOS_LAB_FS_OVL_ADV_PLUS_MERGED_PAYLOAD[] = "/tmp/abi/ovl-adv/plus-merged/payload";
constexpr char MINIOS_LAB_FS_OVL_ADV_FSVERITY_SHA256_FILE[] = "/tmp/abi/ovl-adv/lower/verity-sha256-file";
constexpr char MINIOS_LAB_FS_OVL_ADV_FSVERITY_SHA512_FILE[] = "/tmp/abi/ovl-adv/lower/verity-sha512-file";
constexpr char MINIOS_LAB_FS_OVL_ADV_FSVERITY_UPPER[] = "/tmp/abi/ovl-adv/storage/fsverity-upper";
constexpr char MINIOS_LAB_FS_OVL_ADV_FSVERITY_WORK[] = "/tmp/abi/ovl-adv/storage/fsverity-work";
constexpr char MINIOS_LAB_FS_OVL_ADV_FSVERITY_MERGED[] = "/tmp/abi/ovl-adv/fsverity-merged";
constexpr char MINIOS_LAB_FS_OVL_ADV_FSVERITY_MERGED_SHA256[] = "/tmp/abi/ovl-adv/fsverity-merged/verity-sha256-file";
constexpr char MINIOS_LAB_FS_OVL_ADV_FSVERITY_UPPER_SHA256[] =
    "/tmp/abi/ovl-adv/storage/fsverity-upper/verity-sha256-file";
constexpr char MINIOS_LAB_FS_OVL_ADV_FSVERITY_REQUIRE_UPPER[] = "/tmp/abi/ovl-adv/storage/fsverity-require-upper";
constexpr char MINIOS_LAB_FS_OVL_ADV_FSVERITY_REQUIRE_WORK[] = "/tmp/abi/ovl-adv/storage/fsverity-require-work";
constexpr char MINIOS_LAB_FS_OVL_ADV_FSVERITY_REQUIRE_MERGED[] = "/tmp/abi/ovl-adv/fsverity-require-merged";
constexpr char MINIOS_LAB_FS_OVL_ADV_FSVERITY_MERGED_SHA512[] =
    "/tmp/abi/ovl-adv/fsverity-require-merged/verity-sha512-file";
constexpr char MINIOS_LAB_FS_OVL_ADV_FSVERITY_UPPER_SHA512[] =
    "/tmp/abi/ovl-adv/storage/fsverity-require-upper/verity-sha512-file";
constexpr uint32_t MINIOS_LAB_FS_OVL_ADV_FSVERITY_IOCTL_ENABLE = 0x40806685U;
constexpr uint32_t MINIOS_LAB_FS_OVL_ADV_FSVERITY_IOCTL_MEASURE = 0xc0046686U;
constexpr uint32_t MINIOS_LAB_FS_OVL_ADV_FSVERITY_IOCTL_READ_METADATA = 0xc0286687U;
constexpr uint64_t MINIOS_LAB_FS_OVL_ADV_FSVERITY_METADATA_MERKLE_TREE = 1;
constexpr uint64_t MINIOS_LAB_FS_OVL_ADV_FSVERITY_METADATA_DESCRIPTOR = 2;
constexpr uint64_t MINIOS_LAB_FS_OVL_ADV_FSVERITY_METADATA_SIGNATURE = 3;
constexpr uint64_t MINIOS_LAB_FS_OVL_ADV_FSVERITY_METADATA_UNKNOWN = 4;
constexpr size_t MINIOS_LAB_FS_OVL_ADV_FSVERITY_DESCRIPTOR_BYTES = 256;
constexpr size_t MINIOS_LAB_FS_OVL_ADV_FSVERITY_DESCRIPTOR_ROOT_OFFSET = 16;
constexpr size_t MINIOS_LAB_FS_OVL_ADV_FSVERITY_DESCRIPTOR_SALT_OFFSET = 80;
constexpr size_t MINIOS_LAB_FS_OVL_ADV_FSVERITY_DESCRIPTOR_SIG_SIZE_OFFSET = 4;
constexpr size_t MINIOS_LAB_FS_OVL_ADV_FSVERITY_SIGNATURE_SIZE = 12;
constexpr uint32_t MINIOS_LAB_FS_OVL_ADV_FSVERITY_SIGNATURE_TOO_LONG = 16129;
constexpr uint8_t MINIOS_LAB_FS_OVL_ADV_FSVERITY_SIGNATURE[MINIOS_LAB_FS_OVL_ADV_FSVERITY_SIGNATURE_SIZE] = {
    0x30, 0x82, 0x00, 0x10, 0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d,
};
constexpr size_t MINIOS_LAB_FS_OVL_ADV_FSVERITY_TREE_BYTES = 4096;
constexpr uint64_t MINIOS_LAB_FS_OVL_ADV_FSVERITY_DATA_SIZE_SHA256 = 9000;
constexpr uint64_t MINIOS_LAB_FS_OVL_ADV_FSVERITY_DATA_SIZE_SHA512 = 5000;
constexpr uint32_t MINIOS_LAB_FS_OVL_ADV_FSVERITY_IOCTL_GETFLAGS = 0x80086601U;
constexpr uint64_t MINIOS_LAB_FS_OVL_ADV_FSVERITY_FLAG = 0x00100000ULL;
constexpr uint32_t MINIOS_LAB_FS_OVL_ADV_STATX_BASIC_MASK = 0x7ff;
constexpr uint64_t MINIOS_LAB_FS_OVL_ADV_STATX_ATTR_VERITY = 0x00200000ULL;
constexpr uint32_t MINIOS_LAB_FS_OVL_ADV_FSVERITY_SHA256_ALG = 1;
constexpr uint32_t MINIOS_LAB_FS_OVL_ADV_FSVERITY_SHA512_ALG = 2;
constexpr uint32_t MINIOS_LAB_FS_OVL_ADV_FSVERITY_BLOCK_BYTES = 4096;
constexpr uint32_t MINIOS_LAB_FS_OVL_ADV_FSVERITY_SHA256_LENGTH = 9000;
constexpr uint32_t MINIOS_LAB_FS_OVL_ADV_FSVERITY_SHA512_LENGTH = 5000;
constexpr uint32_t MINIOS_LAB_FS_OVL_ADV_FSVERITY_SHA256_MUL = 13;
constexpr uint32_t MINIOS_LAB_FS_OVL_ADV_FSVERITY_SHA256_ADD = 7;
constexpr uint32_t MINIOS_LAB_FS_OVL_ADV_FSVERITY_SHA512_MUL = 29;
constexpr uint32_t MINIOS_LAB_FS_OVL_ADV_FSVERITY_SHA512_ADD = 3;
constexpr size_t MINIOS_LAB_FS_OVL_ADV_FSVERITY_SHA256_BYTES = 32;
constexpr size_t MINIOS_LAB_FS_OVL_ADV_FSVERITY_SHA512_BYTES = 64;
constexpr size_t MINIOS_LAB_FS_OVL_ADV_FSVERITY_SALT_BYTES = 16;
constexpr size_t MINIOS_LAB_FS_OVL_ADV_FSVERITY_METACOPY_HEADER_BYTES = 4;
constexpr uint8_t MINIOS_LAB_FS_OVL_ADV_FSVERITY_SHA256_DIGEST[MINIOS_LAB_FS_OVL_ADV_FSVERITY_SHA256_BYTES] = {
    0x89, 0x51, 0x09, 0x0e, 0x3b, 0xa7, 0x44, 0x8f, 0x61, 0x21, 0xc4, 0x29, 0xaa, 0x13, 0xd7, 0x0e,
    0xe1, 0xda, 0x79, 0x47, 0x5d, 0x15, 0xd5, 0xa9, 0x9f, 0x77, 0x92, 0x6b, 0x56, 0x70, 0xc6, 0x52};
constexpr uint8_t MINIOS_LAB_FS_OVL_ADV_FSVERITY_SHA256_ROOT[MINIOS_LAB_FS_OVL_ADV_FSVERITY_SHA256_BYTES] = {
    0x61, 0x19, 0x35, 0xf8, 0xa5, 0x39, 0x93, 0x16, 0xbf, 0xab, 0xf3, 0x42, 0x60, 0x72, 0xb2, 0x53,
    0x6a, 0xb5, 0x46, 0x9c, 0xbf, 0xfb, 0x32, 0xe3, 0x34, 0xd1, 0xed, 0x7c, 0x72, 0x65, 0x24, 0xd8};
constexpr uint8_t MINIOS_LAB_FS_OVL_ADV_FSVERITY_SHA256_BLOCK_HASH[MINIOS_LAB_FS_OVL_ADV_FSVERITY_SHA256_BYTES] = {
    0xb7, 0x46, 0x1b, 0xe4, 0xd4, 0xaf, 0x44, 0xf9, 0xcb, 0x5b, 0x1c, 0xbf, 0xdd, 0xf3, 0x9d, 0xf6,
    0x02, 0xc0, 0x5b, 0x61, 0x58, 0x6c, 0xde, 0x78, 0x15, 0x20, 0x1c, 0x77, 0x94, 0x45, 0x5e, 0x00};
constexpr uint8_t MINIOS_LAB_FS_OVL_ADV_FSVERITY_SHA256_LAST_HASH[MINIOS_LAB_FS_OVL_ADV_FSVERITY_SHA256_BYTES] = {
    0x0c, 0xf4, 0x26, 0xde, 0x41, 0x86, 0x78, 0x41, 0xe4, 0x78, 0x3d, 0x4c, 0xcd, 0xbb, 0xf7, 0xd6,
    0x91, 0x43, 0xf3, 0x81, 0xfb, 0x69, 0xd3, 0x7b, 0x4f, 0x31, 0x28, 0xe3, 0xfc, 0x6a, 0x1e, 0x83};
constexpr uint8_t MINIOS_LAB_FS_OVL_ADV_FSVERITY_SHA512_BLOCK_HASH[MINIOS_LAB_FS_OVL_ADV_FSVERITY_SHA512_BYTES] = {
    0xab, 0x4a, 0xd3, 0x49, 0x61, 0xbe, 0x85, 0x1e, 0xd0, 0x4c, 0xf7, 0x64, 0xc5, 0x46, 0x2a, 0xa7,
    0x09, 0xec, 0xdb, 0x53, 0x84, 0x88, 0x3d, 0xfd, 0x64, 0xfa, 0x6e, 0xaf, 0xc6, 0xbe, 0x0e, 0x70,
    0xa5, 0xeb, 0x9e, 0x95, 0x5e, 0x7c, 0x63, 0xd8, 0xad, 0xf3, 0x30, 0xf2, 0xba, 0x64, 0x2d, 0xed,
    0x73, 0x93, 0x46, 0x48, 0xdc, 0x69, 0x4e, 0x2f, 0xad, 0xf5, 0x15, 0xd5, 0x5f, 0xb5, 0x4d, 0xdf};
constexpr uint8_t MINIOS_LAB_FS_OVL_ADV_FSVERITY_SHA512_SECOND_HASH[MINIOS_LAB_FS_OVL_ADV_FSVERITY_SHA512_BYTES] = {
    0x95, 0xc3, 0xa2, 0x9e, 0xf3, 0xf5, 0x46, 0x4a, 0x55, 0xc8, 0xa7, 0xf5, 0x11, 0xca, 0xa0, 0x36,
    0xbe, 0xa4, 0x5a, 0x17, 0x2c, 0x34, 0x6a, 0xb8, 0x04, 0xcf, 0x34, 0xeb, 0x76, 0x4e, 0x3a, 0x07,
    0x99, 0x4a, 0xa0, 0x49, 0x93, 0x0e, 0x08, 0x02, 0xeb, 0x78, 0x29, 0xf0, 0x80, 0x5b, 0x34, 0xc0,
    0x1b, 0x5b, 0xfc, 0xa4, 0xfe, 0xe5, 0xb0, 0xfa, 0x4c, 0xa5, 0x9e, 0x4d, 0xc9, 0x46, 0xde, 0x97};
constexpr uint8_t MINIOS_LAB_FS_OVL_ADV_FSVERITY_SHA512_ROOT[MINIOS_LAB_FS_OVL_ADV_FSVERITY_SHA512_BYTES] = {
    0xd0, 0x58, 0xd0, 0x1e, 0x0e, 0xef, 0x51, 0x0b, 0x4d, 0xe9, 0xb7, 0x30, 0x83, 0xbb, 0x4c, 0xb2,
    0xaa, 0xe4, 0x31, 0xd8, 0xa2, 0x85, 0xac, 0x93, 0xed, 0x1d, 0x00, 0xa8, 0xc0, 0x19, 0x47, 0xd7,
    0x92, 0xde, 0x83, 0xd1, 0xe3, 0x79, 0x8c, 0x3a, 0x80, 0xe0, 0xf0, 0x9d, 0x00, 0x24, 0x8b, 0xf4,
    0x2e, 0x18, 0x8f, 0x5d, 0xdc, 0x90, 0x5f, 0xdb, 0xe2, 0xf4, 0x56, 0xdb, 0x48, 0xb4, 0x09, 0x0a};
constexpr uint8_t MINIOS_LAB_FS_OVL_ADV_FSVERITY_SHA512_DIGEST[MINIOS_LAB_FS_OVL_ADV_FSVERITY_SHA512_BYTES] = {
    0x48, 0x43, 0x4c, 0x6b, 0x8c, 0xa1, 0x57, 0xca, 0x94, 0x59, 0x61, 0x47, 0x8c, 0xc6, 0xbb, 0x5d,
    0x08, 0xed, 0xb7, 0x60, 0xb4, 0x47, 0x17, 0x2c, 0x28, 0x68, 0x70, 0x40, 0x69, 0x88, 0x26, 0xb3,
    0x12, 0x2b, 0x7c, 0x38, 0x98, 0xb1, 0xc2, 0xde, 0x2f, 0x2b, 0x88, 0xa1, 0xbe, 0xcc, 0x08, 0x4b,
    0xaf, 0xfe, 0x94, 0x87, 0xc6, 0x20, 0x87, 0x3a, 0x31, 0xe1, 0xe9, 0x8a, 0x11, 0x63, 0x90, 0x44};
constexpr char MINIOS_LAB_FS_OVL_ADV_HANDLE_FILE[] = "/tmp/abi/ovl-adv/lower/handle-export-file";
constexpr char MINIOS_LAB_FS_OVL_ADV_HANDLE_DIR[] = "/tmp/abi/ovl-adv/lower/handle-export-dir";
constexpr char MINIOS_LAB_FS_OVL_ADV_HANDLE_FILE_TEXT[] = "handle-export-content";
constexpr char MINIOS_LAB_FS_OVL_ADV_HANDLE_UPDATED_TEXT[] = "handle-updated-content";
constexpr char MINIOS_LAB_FS_OVL_ADV_HANDLE_UPPER[] = "/tmp/abi/ovl-adv/storage/handle-upper";
constexpr char MINIOS_LAB_FS_OVL_ADV_HANDLE_WORK[] = "/tmp/abi/ovl-adv/storage/handle-work";
constexpr char MINIOS_LAB_FS_OVL_ADV_HANDLE_MERGED[] = "/tmp/abi/ovl-adv/handle-merged";
constexpr char MINIOS_LAB_FS_OVL_ADV_HANDLE_MERGED_FILE[] = "/tmp/abi/ovl-adv/handle-merged/handle-export-file";
constexpr char MINIOS_LAB_FS_OVL_ADV_HANDLE_MERGED_DIR[] = "/tmp/abi/ovl-adv/handle-merged/handle-export-dir";
constexpr char MINIOS_LAB_FS_OVL_ADV_HANDLE_OFF_UPPER[] = "/tmp/abi/ovl-adv/storage/handle-off-upper";
constexpr char MINIOS_LAB_FS_OVL_ADV_HANDLE_OFF_WORK[] = "/tmp/abi/ovl-adv/storage/handle-off-work";
constexpr char MINIOS_LAB_FS_OVL_ADV_HANDLE_OFF_MERGED[] = "/tmp/abi/ovl-adv/handle-off-merged";
constexpr char MINIOS_LAB_FS_OVL_ADV_HANDLE_STALE_FILE[] = "/tmp/abi/ovl-adv/lower/handle-stale-file";
constexpr char MINIOS_LAB_FS_OVL_ADV_HANDLE_PERSIST_FILE[] = "/tmp/abi/ovl-adv/lower/handle-persist-file";
constexpr char MINIOS_LAB_FS_OVL_ADV_HANDLE_PERSIST_TEXT[] = "handle-persist-lower";
constexpr char MINIOS_LAB_FS_OVL_ADV_HANDLE_PERSIST_UPDATED_TEXT[] = "handle-persist-upper";
constexpr char MINIOS_LAB_FS_OVL_ADV_HANDLE_PERSIST_MERGED_FILE[] =
    "/tmp/abi/ovl-adv/handle-merged/handle-persist-file";
constexpr char MINIOS_LAB_FS_OVL_ADV_HANDLE_UNCOPIED_FILE[] = "/tmp/abi/ovl-adv/lower/handle-uncopied-file";
constexpr char MINIOS_LAB_FS_OVL_ADV_HANDLE_UNCOPIED_TEXT[] = "handle-uncopied-lower";
constexpr char MINIOS_LAB_FS_OVL_ADV_HANDLE_UNCOPIED_MERGED_FILE[] =
    "/tmp/abi/ovl-adv/handle-merged/handle-uncopied-file";
constexpr char MINIOS_LAB_FS_OVL_ADV_HANDLE_REMOUNT[] = "/tmp/abi/ovl-adv/handle-remount";
constexpr char MINIOS_LAB_FS_OVL_ADV_SYMLINK_LOWER_LINK[] = "/tmp/abi/ovl-adv/lower/symlink-lower";
constexpr char MINIOS_LAB_FS_OVL_ADV_SYMLINK_LOWER_TARGET[] = "/tmp/abi/ovl-adv/lower/symlink-target";
constexpr char MINIOS_LAB_FS_OVL_ADV_SYMLINK_TARGET_TEXT[] = "symlink-target-content";
constexpr char MINIOS_LAB_FS_OVL_ADV_SYMLINK_TARGET_REL[] = "symlink-target";
constexpr char MINIOS_LAB_FS_OVL_ADV_SYMLINK_TARGET_REL_ALT[] = "./symlink-target";
constexpr char MINIOS_LAB_FS_OVL_ADV_SYMLINK_UPPER[] = "/tmp/abi/ovl-adv/storage/symlink-upper";
constexpr char MINIOS_LAB_FS_OVL_ADV_SYMLINK_WORK[] = "/tmp/abi/ovl-adv/storage/symlink-work";
constexpr char MINIOS_LAB_FS_OVL_ADV_SYMLINK_MERGED[] = "/tmp/abi/ovl-adv/symlink-merged";
constexpr char MINIOS_LAB_FS_OVL_ADV_SYMLINK_MERGED_LOWER[] = "/tmp/abi/ovl-adv/symlink-merged/symlink-lower";
constexpr char MINIOS_LAB_FS_OVL_ADV_SYMLINK_MERGED_NEW[] = "/tmp/abi/ovl-adv/symlink-merged/symlink-new";
constexpr char MINIOS_LAB_FS_OVL_ADV_SYMLINK_MERGED_TARGET[] = "/tmp/abi/ovl-adv/symlink-merged/symlink-target";
constexpr char MINIOS_LAB_FS_OVL_ADV_SYMLINK_UPPER_NEW[] = "/tmp/abi/ovl-adv/storage/symlink-upper/symlink-new";
constexpr char MINIOS_LAB_FS_OVL_ADV_SYMLINK_COPY_LOWER[] = "/tmp/abi/ovl-adv/lower/symlink-copy-lower";
constexpr char MINIOS_LAB_FS_OVL_ADV_SYMLINK_COPY_MERGED[] = "/tmp/abi/ovl-adv/symlink-merged/symlink-copy-lower";
constexpr char MINIOS_LAB_FS_OVL_ADV_SYMLINK_COPY_UPPER[] = "/tmp/abi/ovl-adv/storage/symlink-upper/symlink-copy-lower";
constexpr char MINIOS_LAB_FS_OVL_ADV_SYMLINK_WORK_INDEX[] = "/tmp/abi/ovl-adv/storage/symlink-work/index";
constexpr char MINIOS_LAB_FS_OVL_ADV_SYMLINK_SOCKET_MERGED[] = "/tmp/abi/ovl-adv/symlink-merged/overlay-socket";
constexpr char MINIOS_LAB_FS_OVL_ADV_SYMLINK_SOCKET_UPPER[] = "/tmp/abi/ovl-adv/storage/symlink-upper/overlay-socket";
constexpr char MINIOS_LAB_FS_OVL_ADV_SYMLINK_SOCKET_BYTE = 'S';
constexpr uint32_t MINIOS_LAB_FS_OVL_ADV_SYMLINK_COPY_UID = 1234;
constexpr uint32_t MINIOS_LAB_FS_OVL_ADV_SYMLINK_COPY_GID = 1235;
constexpr size_t MINIOS_LAB_FS_OVL_ADV_SYMLINK_BYTES = 64;
constexpr size_t MINIOS_LAB_FS_OVL_ADV_HANDLE_MAX_BYTES = 128;
constexpr uint32_t MINIOS_LAB_FS_OVL_ADV_HANDLE_SMALL_BYTES = 4;
constexpr uint64_t MINIOS_LAB_FS_OVL_ADV_HANDLE_AT_EMPTY_PATH = 0x1000;
constexpr size_t MINIOS_LAB_FS_OVL_ADV_INDEX_MAX_ENTRIES = 8;
constexpr size_t MINIOS_LAB_FS_OVL_ADV_INDEX_NAME_MIN_BYTES = 32;
constexpr size_t MINIOS_LAB_FS_OVL_ADV_INDEX_PATH_BYTES = 256;

struct LabOverlayDirEntry {
    char name[256];
};

struct LabFsverityEnableArg {
    uint32_t version;
    uint32_t hash_algorithm;
    uint32_t block_size;
    uint32_t salt_size;
    uint64_t salt_ptr;
    uint32_t sig_size;
    uint32_t reserved1;
    uint64_t sig_ptr;
    uint64_t reserved2[11];
};
static_assert(sizeof(LabFsverityEnableArg) == 128);

struct LabFsverityDigest {
    uint16_t algorithm;
    uint16_t size;
    uint8_t digest[MINIOS_LAB_FS_OVL_ADV_FSVERITY_SHA512_BYTES]{};
};

struct LabFsverityReadMetadataArg {
    uint64_t metadata_type;
    uint64_t offset;
    uint64_t length;
    uint64_t buf_ptr;
    uint64_t reserved;
};
static_assert(sizeof(LabFsverityReadMetadataArg) == 40);

struct LabFileHandle {
    uint32_t bytes;
    int32_t type;
    uint8_t data[MINIOS_LAB_FS_OVL_ADV_HANDLE_MAX_BYTES]{};
};

struct LabFileCapData {
    uint32_t magic_etc;
    uint32_t permitted_low;
    uint32_t inheritable_low;
    uint32_t permitted_high;
    uint32_t inheritable_high;
    uint32_t root_id;
};
static_assert(sizeof(LabFileCapData) == 24);

LabFileCapData make_file_cap(uint32_t magic, uint32_t permitted_low, uint32_t inheritable_low) {
    return {magic, permitted_low, inheritable_low, 0, 0, 0};
}

bool set_low_capability_sets(uint32_t effective, uint32_t permitted, uint32_t inheritable) {
    LabCapData data[2]{};
    if (!get_capabilities(data)) {
        return false;
    }
    data[0].effective = effective;
    data[0].permitted = permitted;
    data[0].inheritable = inheritable;
    data[1] = {};
    LabCapHeader header{MINIOS_LAB_FS_CAP_VERSION, 0};
    return syscall(SYS_capset, &header, data) == 0;
}

int32_t filecaps_child(int32_t argc, char** argv) {
    if (argc != 3) {
        return 1;
    }
    const char* const mode = argv[2];
    if (!strcmp(mode, "effective")) {
        LabCapData caps[2]{};
        if (!get_capabilities(caps)) {
            return 2;
        }
        if ((caps[0].permitted & MINIOS_LAB_FS_CAP_DAC_OVERRIDE) == 0) {
            return 3;
        }
        if ((caps[0].effective & MINIOS_LAB_FS_CAP_DAC_OVERRIDE) == 0) {
            return 4;
        }
        const auto fd = open(MINIOS_LAB_FS_CAP_SECRET_PATH, O_RDONLY);
        if (fd < 0) {
            return 5;
        }
        close(fd);
        return 0;
    }
    if (!strcmp(mode, "noneffective")) {
        LabCapData caps[2]{};
        if (!get_capabilities(caps)) {
            return 6;
        }
        if ((caps[0].permitted & MINIOS_LAB_FS_CAP_DAC_OVERRIDE) == 0) {
            return 7;
        }
        if (caps[0].effective != 0) {
            return 8;
        }
        const auto fd = open(MINIOS_LAB_FS_CAP_SECRET_PATH, O_RDONLY);
        if (fd >= 0) {
            close(fd);
            return 9;
        }
        if (errno != EACCES) {
            return 10;
        }
        return 0;
    }
    if (!strcmp(mode, "setup-ambient-normal") || !strcmp(mode, "setup-ambient-privileged")) {
        LabCapData caps[2]{};
        if (!get_capabilities(caps)) {
            return 11;
        }
        if ((caps[0].permitted & MINIOS_LAB_FS_CAP_NET_BIND_SERVICE) == 0) {
            return 12;
        }
        if (!set_low_capability_sets(MINIOS_LAB_FS_CAP_NET_BIND_SERVICE, MINIOS_LAB_FS_CAP_NET_BIND_SERVICE,
                                     MINIOS_LAB_FS_CAP_NET_BIND_SERVICE)) {
            return 13;
        }
        if (prctl(PR_CAP_AMBIENT, PR_CAP_AMBIENT_RAISE, MINIOS_LAB_FS_CAP_NET_BIND_SERVICE_INDEX, 0, 0) != 0) {
            return 14;
        }
        if (prctl(PR_CAP_AMBIENT, PR_CAP_AMBIENT_IS_SET, MINIOS_LAB_FS_CAP_NET_BIND_SERVICE_INDEX, 0, 0) != 1) {
            return 15;
        }
        const char* target = "/musl";
        if (!strcmp(mode, "setup-ambient-privileged")) {
            target = MINIOS_LAB_FS_CAP_PRIV_PATH;
        }
        const char* child_mode = "ambient";
        if (!strcmp(mode, "setup-ambient-privileged")) {
            child_mode = "privileged-ambient-cleared";
        }
        const char* const args[] = {target, "filecapschild", child_mode, nullptr};
        const char* const env[] = {nullptr};
        execve(target, const_cast<char* const*>(args), const_cast<char* const*>(env));
        return 16;
    }
    if (!strcmp(mode, "ambient")) {
        LabCapData caps[2]{};
        if (!get_capabilities(caps)) {
            return 17;
        }
        if ((caps[0].permitted & MINIOS_LAB_FS_CAP_NET_BIND_SERVICE) == 0) {
            return 18;
        }
        if ((caps[0].effective & MINIOS_LAB_FS_CAP_NET_BIND_SERVICE) == 0) {
            return 19;
        }
        if ((caps[0].inheritable & MINIOS_LAB_FS_CAP_NET_BIND_SERVICE) == 0) {
            return 20;
        }
        if (prctl(PR_CAP_AMBIENT, PR_CAP_AMBIENT_IS_SET, MINIOS_LAB_FS_CAP_NET_BIND_SERVICE_INDEX, 0, 0) != 1) {
            return 21;
        }
        return 0;
    }
    if (!strcmp(mode, "privileged-ambient-cleared")) {
        LabCapData caps[2]{};
        if (!get_capabilities(caps)) {
            return 22;
        }
        if (prctl(PR_CAP_AMBIENT, PR_CAP_AMBIENT_IS_SET, MINIOS_LAB_FS_CAP_NET_BIND_SERVICE_INDEX, 0, 0) != 0) {
            return 23;
        }
        if ((caps[0].permitted & MINIOS_LAB_FS_CAP_DAC_OVERRIDE) == 0) {
            return 24;
        }
        if ((caps[0].effective & MINIOS_LAB_FS_CAP_DAC_OVERRIDE) == 0) {
            return 25;
        }
        if ((caps[0].inheritable & MINIOS_LAB_FS_CAP_NET_BIND_SERVICE) == 0) {
            return 26;
        }
        return 0;
    }
    if (!strcmp(mode, "ambient-denied")) {
        if (prctl(PR_CAP_AMBIENT, PR_CAP_AMBIENT_RAISE, MINIOS_LAB_FS_CAP_NET_BIND_SERVICE_INDEX, 0, 0) != -1) {
            return 27;
        }
        if (errno != EPERM) {
            return 28;
        }
        if (prctl(PR_CAP_AMBIENT, PR_CAP_AMBIENT_IS_SET, MINIOS_LAB_FS_CAP_NET_BIND_SERVICE_INDEX, 0, 0) != 0) {
            return 29;
        }
        if (prctl(PR_CAP_AMBIENT, PR_CAP_AMBIENT_LOWER, MINIOS_LAB_FS_CAP_NET_BIND_SERVICE_INDEX, 0, 0) != 0) {
            return 30;
        }
        if (prctl(PR_CAP_AMBIENT, PR_CAP_AMBIENT_CLEAR_ALL, 0, 0, 0) != 0) {
            return 31;
        }
        return 0;
    }
    if (!strcmp(mode, "setcap-denied")) {
        const auto data = make_file_cap(MINIOS_LAB_FS_CAP_EFFECTIVE_MAGIC, MINIOS_LAB_FS_CAP_DAC_OVERRIDE, 0);
        if (setxattr(MINIOS_LAB_FS_CAP_SECRET_PATH, "security.capability", &data, sizeof(data), 0) != -1) {
            return 32;
        }
        if (errno != EPERM) {
            return 33;
        }
        return 0;
    }
    if (!strcmp(mode, "userns-cap") || !strcmp(mode, "userns-nocap")) {
        LabCapData caps[2]{};
        if (!get_capabilities(caps)) {
            return 35;
        }
        const auto effective = (caps[0].effective & MINIOS_LAB_FS_CAP_DAC_OVERRIDE) != 0;
        if (!strcmp(mode, "userns-cap")) {
            if (!effective) {
                return 36;
            }
            const auto fd = open(MINIOS_LAB_FS_USERNS_FS_SECRET, O_RDONLY);
            if (fd < 0) {
                return 37;
            }
            const auto ok = read_text(fd, MINIOS_LAB_FS_USERNS_FS_SECRET_TEXT);
            close(fd);
            return ok ? 0 : 38;
        }
        if (effective) {
            return 39;
        }
        const auto fd = open(MINIOS_LAB_FS_USERNS_FS_SECRET, O_RDONLY);
        if (fd >= 0) {
            close(fd);
            return 40;
        }
        return errno == EACCES ? 0 : 41;
    }
    return 34;
}

int32_t run_uid_child(const char* const* argv) {
    const auto child = fork();
    if (child < 0) {
        return -1;
    }
    if (!child) {
        if (setgroups(0, nullptr) != 0) {
            _exit(110);
        }
        if (setresgid(1000, 1000, 1000) != 0) {
            _exit(111);
        }
        if (setresuid(1000, 1000, 1000) != 0) {
            _exit(112);
        }
        const char* const env[] = {nullptr};
        execve(argv[0], const_cast<char* const*>(argv), const_cast<char* const*>(env));
        _exit(113);
    }
    int32_t status = 0;
    if (waitpid(child, &status, 0) != child) {
        return -1;
    }
    if (!WIFEXITED(status)) {
        return -2;
    }
    return WEXITSTATUS(status);
}

int32_t filecaps() {
    constexpr char MINIOS_LAB_FS_CAP_PREFIX[] = "/musl";
    constexpr char MINIOS_LAB_FS_CAP_SECRET[] = "/tmp/abi/fs-cap-secret";
    constexpr char MINIOS_LAB_FS_CAP_XATTR[] = "security.capability";
    unlink(MINIOS_LAB_FS_CAP_EXEC_PATH);
    unlink(MINIOS_LAB_FS_CAP_PRIV_PATH);
    unlink(MINIOS_LAB_FS_CAP_SECRET);
    const auto secret = open(MINIOS_LAB_FS_CAP_SECRET, O_CREAT | O_RDWR | O_TRUNC, 0600);
    if (secret < 0 || !write_text(secret, "secret")) {
        return 1;
    }
    close(secret);
    const char* const copies[] = {MINIOS_LAB_FS_CAP_EXEC_PATH, MINIOS_LAB_FS_CAP_PRIV_PATH};
    for (const auto* const target : copies) {
        const auto source = open(MINIOS_LAB_FS_CAP_PREFIX, O_RDONLY);
        if (source < 0) {
            return 2;
        }
        const auto destination = open(target, O_CREAT | O_RDWR | O_TRUNC, 0755);
        if (destination < 0) {
            close(source);
            return 3;
        }
        char copy_buffer[4096]{};
        for (;;) {
            const auto count = read(source, copy_buffer, sizeof(copy_buffer));
            if (count < 0) {
                close(source);
                close(destination);
                return 4;
            }
            if (count == 0) {
                break;
            }
            if (write(destination, copy_buffer, static_cast<size_t>(count)) != count) {
                close(source);
                close(destination);
                return 5;
            }
        }
        close(source);
        close(destination);
        if (chmod(target, 0755) != 0) {
            return 6;
        }
    }
    const auto effective = make_file_cap(MINIOS_LAB_FS_CAP_EFFECTIVE_MAGIC, MINIOS_LAB_FS_CAP_DAC_OVERRIDE, 0);
    const auto plain = make_file_cap(MINIOS_LAB_FS_CAP_PLAIN_MAGIC, MINIOS_LAB_FS_CAP_DAC_OVERRIDE, 0);
    const auto ambient = make_file_cap(MINIOS_LAB_FS_CAP_EFFECTIVE_MAGIC, MINIOS_LAB_FS_CAP_NET_BIND_SERVICE, 0);
    const auto effective_dac = make_file_cap(MINIOS_LAB_FS_CAP_EFFECTIVE_MAGIC, MINIOS_LAB_FS_CAP_DAC_OVERRIDE, 0);
    if (setxattr(MINIOS_LAB_FS_CAP_EXEC_PATH, MINIOS_LAB_FS_CAP_XATTR, &effective, sizeof(effective), 0) != 0) {
        return 7;
    }
    uint8_t stored[32]{};
    const auto stored_size = getxattr(MINIOS_LAB_FS_CAP_EXEC_PATH, MINIOS_LAB_FS_CAP_XATTR, stored, sizeof(stored));
    if (stored_size != 24 && stored_size != 20) {
        return 8;
    }
    uint32_t stored_magic = 0;
    uint32_t stored_permitted = 0;
    memcpy(&stored_magic, stored, sizeof(stored_magic));
    memcpy(&stored_permitted, stored + 4, sizeof(stored_permitted));
    const auto revision = stored_magic & 0xFF000000U;
    if (revision != 0x03000000U && revision != 0x02000000U) {
        return 8;
    }
    if ((stored_magic & 1U) == 0 || (stored_permitted & MINIOS_LAB_FS_CAP_DAC_OVERRIDE) == 0) {
        return 9;
    }
    if (!list_contains(MINIOS_LAB_FS_CAP_EXEC_PATH, MINIOS_LAB_FS_CAP_XATTR)) {
        return 10;
    }
    // 格式和标志校验。
    if (setxattr(MINIOS_LAB_FS_CAP_EXEC_PATH, MINIOS_LAB_FS_CAP_XATTR, &effective, sizeof(effective) - 1, 0) != -1 ||
        errno != EINVAL) {
        return 11;
    }
    auto bad_magic = effective;
    bad_magic.magic_etc = 0x04000001U;
    if (setxattr(MINIOS_LAB_FS_CAP_EXEC_PATH, MINIOS_LAB_FS_CAP_XATTR, &bad_magic, sizeof(bad_magic), 0) != -1 ||
        errno != EINVAL) {
        return 12;
    }
    auto bad_flags = effective;
    bad_flags.magic_etc = 0x03000002U;
    if (setxattr(MINIOS_LAB_FS_CAP_EXEC_PATH, MINIOS_LAB_FS_CAP_XATTR, &bad_flags, sizeof(bad_flags), 0) != -1 ||
        errno != EINVAL) {
        return 14;
    }
    const char* const effective_args[] = {MINIOS_LAB_FS_CAP_EXEC_PATH, "filecapschild", "effective", nullptr};
    if (run_uid_child(effective_args) != 0) {
        return 15;
    }
    if (setxattr(MINIOS_LAB_FS_CAP_EXEC_PATH, MINIOS_LAB_FS_CAP_XATTR, &plain, sizeof(plain), 0) != 0) {
        return 16;
    }
    const char* const plain_args[] = {MINIOS_LAB_FS_CAP_EXEC_PATH, "filecapschild", "noneffective", nullptr};
    if (run_uid_child(plain_args) != 0) {
        return 17;
    }
    if (setxattr(MINIOS_LAB_FS_CAP_EXEC_PATH, MINIOS_LAB_FS_CAP_XATTR, &ambient, sizeof(ambient), 0) != 0) {
        return 18;
    }
    const char* const ambient_args[] = {MINIOS_LAB_FS_CAP_EXEC_PATH, "filecapschild", "setup-ambient-normal", nullptr};
    if (run_uid_child(ambient_args) != 0) {
        return 19;
    }
    if (setxattr(MINIOS_LAB_FS_CAP_PRIV_PATH, MINIOS_LAB_FS_CAP_XATTR, &effective_dac, sizeof(effective_dac), 0) != 0) {
        return 20;
    }
    const char* const privileged_args[] = {MINIOS_LAB_FS_CAP_EXEC_PATH, "filecapschild", "setup-ambient-privileged",
                                           nullptr};
    if (run_uid_child(privileged_args) != 0) {
        return 21;
    }
    const char* const denied_args[] = {"/musl", "filecapschild", "ambient-denied", nullptr};
    if (run_uid_child(denied_args) != 0) {
        return 22;
    }
    const char* const setcap_args[] = {"/musl", "filecapschild", "setcap-denied", nullptr};
    if (run_uid_child(setcap_args) != 0) {
        return 23;
    }
    if (removexattr(MINIOS_LAB_FS_CAP_EXEC_PATH, MINIOS_LAB_FS_CAP_XATTR) != 0) {
        return 24;
    }
    if (getxattr(MINIOS_LAB_FS_CAP_EXEC_PATH, MINIOS_LAB_FS_CAP_XATTR, stored, sizeof(stored)) != -1 ||
        errno != ENODATA) {
        return 25;
    }
    unlink(MINIOS_LAB_FS_CAP_EXEC_PATH);
    unlink(MINIOS_LAB_FS_CAP_PRIV_PATH);
    unlink(MINIOS_LAB_FS_CAP_SECRET);
    return report("filecaps-ok\n");
}

bool read_file_text(const char* path, char* buffer, size_t capacity, size_t& length) {
    const auto fd = open(path, O_RDONLY);
    if (fd < 0) {
        return false;
    }
    length = 0;
    while (length + 1 < capacity) {
        const auto count = read(fd, buffer + length, capacity - 1 - length);
        if (count <= 0) {
            break;
        }
        length += static_cast<size_t>(count);
    }
    close(fd);
    buffer[length] = '\0';
    return true;
}

bool read_status_text(const char* path, char* buffer, size_t capacity, size_t& length) {
    return read_file_text(path, buffer, capacity, length) && length > 0;
}

bool status_line(const char* text, const char* key, char* out, size_t capacity) {
    const auto key_length = strlen(key);
    for (const char* line = text; line && *line;) {
        if (strncmp(line, key, key_length) == 0) {
            const char* value = line + key_length;
            while (*value == ' ' || *value == '\t') {
                ++value;
            }
            size_t used = 0;
            while (*value && *value != '\n') {
                if (used + 1 >= capacity) {
                    break;
                }
                out[used++] = *value++;
            }
            out[used] = '\0';
            return true;
        }
        const char* next = strchr(line, '\n');
        line = next ? next + 1 : nullptr;
    }
    return false;
}

bool parse_status_numbers(const char* text, uint64_t* values, size_t count) {
    const char* p = text;
    for (size_t i = 0; i < count; ++i) {
        while (*p == ' ' || *p == '\t') {
            ++p;
        }
        if (*p < '0' || *p > '9') {
            return false;
        }
        uint64_t value = 0;
        while (*p >= '0' && *p <= '9') {
            value = value * 10 + static_cast<uint64_t>(*p - '0');
            ++p;
        }
        values[i] = value;
    }
    while (*p == ' ' || *p == '\t') {
        ++p;
    }
    return *p == '\0';
}

bool status_number_equals(const char* text, const char* key, uint64_t expected) {
    char value[64]{};
    uint64_t numbers[1]{};
    if (!status_line(text, key, value, sizeof(value))) {
        return false;
    }
    if (!parse_status_numbers(value, numbers, 1)) {
        return false;
    }
    return numbers[0] == expected;
}

bool parse_status_hex(const char* text, uint64_t& value) {
    value = 0;
    if (!text[0]) {
        return false;
    }
    for (const char* p = text; *p; ++p) {
        uint32_t digit = 0;
        if (*p >= '0' && *p <= '9') {
            digit = static_cast<uint32_t>(*p - '0');
        } else if (*p >= 'a' && *p <= 'f') {
            digit = static_cast<uint32_t>(*p - 'a' + 10);
        } else {
            return false;
        }
        value = (value << 4) | digit;
    }
    return true;
}

bool status_contains_number(const char* text, uint64_t wanted) {
    const char* p = text;
    while (*p) {
        while (*p == ' ' || *p == '\t') {
            ++p;
        }
        if (!*p) {
            break;
        }
        uint64_t value = 0;
        while (*p >= '0' && *p <= '9') {
            value = value * 10 + static_cast<uint64_t>(*p - '0');
            ++p;
        }
        if (value == wanted) {
            return true;
        }
        if (*p == '\0') {
            break;
        }
        if (*p != ' ' && *p != '\t') {
            return false;
        }
    }
    return false;
}

bool format_decimal(char* out, size_t capacity, uint32_t value) {
    char digits[16]{};
    size_t count = 0;
    do {
        digits[count++] = static_cast<char>('0' + value % 10);
        value /= 10;
    } while (value);
    if (count + 1 > capacity) {
        return false;
    }
    for (size_t i = 0; i < count; ++i) {
        out[i] = digits[count - 1 - i];
    }
    out[count] = '\0';
    return true;
}

bool format_pid_subpath(char* out, size_t capacity, uint32_t pid, const char* suffix) {
    constexpr char MINIOS_LAB_FS_PROC_PREFIX[] = "/proc/";
    char digits[16]{};
    size_t count = 0;
    uint32_t value = pid;
    do {
        digits[count++] = static_cast<char>('0' + value % 10);
        value /= 10;
    } while (value);
    const auto prefix_length = strlen(MINIOS_LAB_FS_PROC_PREFIX);
    const auto suffix_length = strlen(suffix);
    const auto needed = prefix_length + count + suffix_length;
    if (needed + 1 > capacity) {
        return false;
    }
    memcpy(out, MINIOS_LAB_FS_PROC_PREFIX, prefix_length);
    for (size_t i = 0; i < count; ++i) {
        out[prefix_length + i] = digits[count - 1 - i];
    }
    memcpy(out + prefix_length + count, suffix, suffix_length + 1);
    return true;
}

bool format_pid_fd_subpath(char* out, size_t capacity, uint32_t pid, const char* suffix, uint32_t fd) {
    char base[128]{};
    if (!format_pid_subpath(base, sizeof(base), pid, suffix)) {
        return false;
    }
    char digits[16]{};
    size_t count = 0;
    uint32_t value = fd;
    do {
        digits[count++] = static_cast<char>('0' + value % 10);
        value /= 10;
    } while (value);
    const auto prefix_length = strlen(base);
    if (prefix_length + count + 1 > capacity) {
        return false;
    }
    memcpy(out, base, prefix_length);
    for (size_t i = 0; i < count; ++i) {
        out[prefix_length + i] = digits[count - 1 - i];
    }
    out[prefix_length + count] = '\0';
    return true;
}

bool format_pid_task_subpath(char* out, size_t capacity, uint32_t pid, uint32_t tid, const char* suffix) {
    char base[128]{};
    if (!format_pid_fd_subpath(base, sizeof(base), pid, "/task/", tid)) {
        return false;
    }
    const auto base_length = strlen(base);
    const auto suffix_length = strlen(suffix);
    if (base_length + suffix_length + 1 > capacity) {
        return false;
    }
    memcpy(out, base, base_length);
    memcpy(out + base_length, suffix, suffix_length + 1);
    return true;
}

bool format_pid_status_path(char* out, size_t capacity, uint32_t pid) {
    return format_pid_subpath(out, capacity, pid, "/status");
}

bool parse_leading_numbers(const char* text, uint64_t* values, size_t count) {
    const char* p = text;
    for (size_t i = 0; i < count; ++i) {
        while (*p == ' ' || *p == '\t') {
            ++p;
        }
        if (*p < '0' || *p > '9') {
            return false;
        }
        uint64_t value = 0;
        while (*p >= '0' && *p <= '9') {
            value = value * 10 + static_cast<uint64_t>(*p - '0');
            ++p;
        }
        values[i] = value;
    }
    return true;
}

bool parse_octal_number(const char* text, uint64_t& out) {
    const char* p = text;
    while (*p == ' ' || *p == '\t') {
        ++p;
    }
    if (*p < '0' || *p > '7') {
        return false;
    }
    uint64_t value = 0;
    while (*p >= '0' && *p <= '7') {
        value = value * 8 + static_cast<uint64_t>(*p - '0');
        ++p;
    }
    while (*p == ' ' || *p == '\t') {
        ++p;
    }
    if (*p != '\0' && *p != '\n') {
        return false;
    }
    out = value;
    return true;
}

bool parse_proc_stat(const char* text, uint64_t& pid, char& state, uint64_t* tail, size_t& tail_count) {
    const char* open = strchr(text, '(');
    if (!open) {
        return false;
    }
    const char* p = text;
    while (*p == ' ' || *p == '\t') {
        ++p;
    }
    if (*p < '0' || *p > '9') {
        return false;
    }
    pid = 0;
    while (*p >= '0' && *p <= '9') {
        pid = pid * 10 + static_cast<uint64_t>(*p - '0');
        ++p;
    }
    while (*p == ' ' || *p == '\t') {
        ++p;
    }
    if (p != open || open[1] == ')') {
        return false;
    }
    const char* close = strrchr(text, ')');
    if (!close) {
        return false;
    }
    if (close[1] != ' ' || close[2] == '\0') {
        return false;
    }
    state = close[2];
    p = close + 3;
    size_t count = 0;
    while (*p && *p != '\n') {
        while (*p == ' ') {
            ++p;
        }
        if (*p == '\0' || *p == '\n') {
            break;
        }
        if (*p == '-') {
            ++p;
        }
        if (*p < '0' || *p > '9') {
            return false;
        }
        uint64_t value = 0;
        while (*p >= '0' && *p <= '9') {
            value = value * 10 + static_cast<uint64_t>(*p - '0');
            ++p;
        }
        if (count < 64) {
            tail[count] = value;
        }
        ++count;
    }
    tail_count = count;
    return true;
}

int32_t procinfo_child() {
    const auto child_pid = getpid();
    if (setgroups(2, nullptr) == 0) {
        return 90;
    }
    const gid_t groups[2] = {5000, 6000};
    if (setgroups(2, groups) != 0) {
        return 1;
    }
    if (setresgid(2000, 2000, 2000) != 0) {
        return 2;
    }
    if (setresuid(1000, 1000, 1000) != 0) {
        return 3;
    }
    char buffer[2048]{};
    size_t length = 0;
    if (!read_status_text("/proc/self/status", buffer, sizeof(buffer), length)) {
        return 4;
    }
    char value[256]{};
    if (!status_line(buffer, "Uid:", value, sizeof(value))) {
        return 5;
    }
    uint64_t numbers[4]{};
    if (!parse_status_numbers(value, numbers, 4)) {
        return 6;
    }
    for (size_t i = 0; i < 4; ++i) {
        if (numbers[i] != 1000) {
            return 6;
        }
    }
    if (!status_line(buffer, "Gid:", value, sizeof(value))) {
        return 7;
    }
    if (!parse_status_numbers(value, numbers, 4)) {
        return 8;
    }
    for (size_t i = 0; i < 4; ++i) {
        if (numbers[i] != 2000) {
            return 8;
        }
    }
    if (!status_line(buffer, "Groups:", value, sizeof(value))) {
        return 9;
    }
    if (!status_contains_number(value, 5000) || !status_contains_number(value, 6000)) {
        return 10;
    }
    const char* const caps[] = {"CapInh:", "CapPrm:", "CapEff:", "CapAmb:"};
    for (const auto* key : caps) {
        if (!status_line(buffer, key, value, sizeof(value))) {
            return 11;
        }
        uint64_t parsed = 0;
        if (!parse_status_hex(value, parsed) || parsed != 0) {
            return 12;
        }
    }
    char path[64]{};
    if (!format_pid_status_path(path, sizeof(path), child_pid)) {
        return 13;
    }
    char second[2048]{};
    size_t second_length = 0;
    if (!read_status_text(path, second, sizeof(second), second_length)) {
        return 14;
    }
    if (!status_line(second, "Groups:", value, sizeof(value))) {
        return 15;
    }
    if (!status_contains_number(value, 5000) || !status_contains_number(value, 6000)) {
        return 16;
    }
    char oom[64]{};
    size_t oom_length = 0;
    if (!read_status_text("/proc/self/oom_score_adj", oom, sizeof(oom), oom_length)) {
        return 20;
    }
    if (strcmp(oom, "-300\n") != 0) {
        return 21;
    }
    char cmdline[256]{};
    size_t cmdline_length = 0;
    if (!read_status_text("/proc/self/cmdline", cmdline, sizeof(cmdline), cmdline_length)) {
        return 18;
    }
    constexpr char MINIOS_LAB_FS_PROC_CMD_PROCINFO[] = "/musl\0procinfo\0";
    if (cmdline_length != sizeof(MINIOS_LAB_FS_PROC_CMD_PROCINFO) - 1) {
        return 19;
    }
    if (memcmp(cmdline, MINIOS_LAB_FS_PROC_CMD_PROCINFO, cmdline_length) != 0) {
        return 19;
    }
    if (prctl(PR_CAPBSET_DROP, 11, 0, 0, 0) != -1 || errno != EPERM) {
        return 17;
    }
    if (prctl(PR_GET_DUMPABLE, 0, 0, 0, 0) != 0) {
        return 22;
    }
    if (prctl(PR_GET_IO_FLUSHER, 0, 0, 0, 0) != -1 || errno != EPERM) {
        return 23;
    }
    if (prctl(PR_SET_IO_FLUSHER, 1, 0, 0, 0) != -1 || errno != EPERM) {
        return 24;
    }
    return 0;
}

bool directory_has_entry(const char* path, const char* wanted) {
    const auto fd = open(path, O_RDONLY | O_DIRECTORY);
    if (fd < 0) {
        return false;
    }
    char buffer[2048]{};
    for (;;) {
        const auto bytes = syscall(SYS_getdents64, fd, buffer, sizeof(buffer));
        if (bytes <= 0) {
            break;
        }
        size_t offset = 0;
        while (offset + 19 <= static_cast<size_t>(bytes)) {
            const auto* const entry = buffer + offset;
            uint64_t ino = 0;
            uint16_t records = 0;
            memcpy(&ino, entry, sizeof(ino));
            memcpy(&records, entry + 16, sizeof(records));
            (void)ino;
            if (records < 19 || offset + records > static_cast<size_t>(bytes)) {
                close(fd);
                return false;
            }
            const auto* const name = entry + 19;
            const auto max_name = static_cast<size_t>(records - 19);
            size_t name_len = 0;
            while (name_len < max_name && name[name_len]) {
                ++name_len;
            }
            if (name_len == strlen(wanted) && memcmp(name, wanted, name_len) == 0) {
                close(fd);
                return true;
            }
            offset += records;
        }
    }
    close(fd);
    return false;
}

bool maps_line_contains(const char* maps, const char* prefix, const char* needle) {
    const auto* const line = strstr(maps, prefix);
    if (!line) {
        return false;
    }
    const auto* const end = strchr(line, '\n');
    const auto length = end ? static_cast<size_t>(end - line) : strlen(line);
    const auto* const found = strstr(line, needle);
    return found && found < line + length;
}

int32_t procinfo_dynamic_files(uint32_t own_pid) {
    constexpr char MINIOS_LAB_FS_PROC_TARGET[] = "/tmp/abi/procinfo-fd-target";
    constexpr uintptr_t MINIOS_LAB_FS_PROC_MAP_ADDRESS = 0x30000000ULL;
    constexpr size_t MINIOS_LAB_FS_PROC_MAP_BYTES = 8192;
    constexpr size_t MINIOS_LAB_FS_PROC_MAPS_CAPACITY = 4096;
    unlink(MINIOS_LAB_FS_PROC_TARGET);
    const auto target_fd = open(MINIOS_LAB_FS_PROC_TARGET, O_CREAT | O_RDWR | O_TRUNC, 0600);
    if (target_fd < 0) {
        return 50;
    }
    char fd_name[16]{};
    if (!format_decimal(fd_name, sizeof(fd_name), static_cast<uint32_t>(target_fd))) {
        close(target_fd);
        return 51;
    }
    if (!directory_has_entry("/proc/self/fd", fd_name)) {
        close(target_fd);
        return 52;
    }
    constexpr char MINIOS_LAB_FS_PROC_FD_PREFIX[] = "/proc/self/fd/";
    char link_path[96]{};
    const auto prefix_length = strlen(MINIOS_LAB_FS_PROC_FD_PREFIX);
    const auto fd_length = strlen(fd_name);
    if (prefix_length + fd_length + 1 > sizeof(link_path)) {
        close(target_fd);
        return 53;
    }
    memcpy(link_path, MINIOS_LAB_FS_PROC_FD_PREFIX, prefix_length);
    memcpy(link_path + prefix_length, fd_name, fd_length + 1);
    char link_target[256]{};
    const auto target_length = strlen(MINIOS_LAB_FS_PROC_TARGET);
    const auto linked = readlink(link_path, link_target, sizeof(link_target) - 1);
    if (linked != static_cast<ssize_t>(target_length)) {
        close(target_fd);
        return 54;
    }
    if (memcmp(link_target, MINIOS_LAB_FS_PROC_TARGET, target_length) != 0) {
        close(target_fd);
        return 55;
    }
    if (!directory_has_entry("/proc/self/fdinfo", fd_name)) {
        close(target_fd);
        return 71;
    }
    constexpr char MINIOS_LAB_FS_PROC_FDINFO_PREFIX[] = "/proc/self/fdinfo/";
    char fdinfo_path[96]{};
    const auto info_prefix_length = strlen(MINIOS_LAB_FS_PROC_FDINFO_PREFIX);
    if (info_prefix_length + fd_length + 1 > sizeof(fdinfo_path)) {
        close(target_fd);
        return 72;
    }
    memcpy(fdinfo_path, MINIOS_LAB_FS_PROC_FDINFO_PREFIX, info_prefix_length);
    memcpy(fdinfo_path + info_prefix_length, fd_name, fd_length + 1);
    if (write(target_fd, "abc", 3) != 3) {
        close(target_fd);
        return 73;
    }
    if (lseek(target_fd, 2, SEEK_SET) != 2) {
        close(target_fd);
        return 74;
    }
    struct stat target_info{};
    if (fstat(target_fd, &target_info) != 0) {
        close(target_fd);
        return 75;
    }
    char fdinfo[1024]{};
    char fdinfo_value[256]{};
    size_t fdinfo_length = 0;
    if (!read_status_text(fdinfo_path, fdinfo, sizeof(fdinfo), fdinfo_length)) {
        close(target_fd);
        return 76;
    }
    if (!status_line(fdinfo, "pos:", fdinfo_value, sizeof(fdinfo_value))) {
        close(target_fd);
        return 77;
    }
    uint64_t fdinfo_values[1]{};
    if (!parse_leading_numbers(fdinfo_value, fdinfo_values, 1) || fdinfo_values[0] != 2) {
        close(target_fd);
        return 78;
    }
    if (!status_line(fdinfo, "flags:", fdinfo_value, sizeof(fdinfo_value))) {
        close(target_fd);
        return 79;
    }
    uint64_t fdinfo_flags = 0;
    if (!parse_octal_number(fdinfo_value, fdinfo_flags)) {
        close(target_fd);
        return 80;
    }
    if ((fdinfo_flags & O_ACCMODE) != O_RDWR || (fdinfo_flags & O_APPEND) != 0) {
        close(target_fd);
        return 81;
    }
    if (!status_line(fdinfo, "mnt_id:", fdinfo_value, sizeof(fdinfo_value))) {
        close(target_fd);
        return 82;
    }
    if (!parse_leading_numbers(fdinfo_value, fdinfo_values, 1)) {
        close(target_fd);
        return 83;
    }
    if (!status_line(fdinfo, "ino:", fdinfo_value, sizeof(fdinfo_value))) {
        close(target_fd);
        return 84;
    }
    if (!parse_leading_numbers(fdinfo_value, fdinfo_values, 1)) {
        close(target_fd);
        return 85;
    }
    if (fdinfo_values[0] != static_cast<uint64_t>(target_info.st_ino)) {
        close(target_fd);
        return 86;
    }
    close(target_fd);
    if (open("/proc/self/fdinfo/1000", O_RDONLY) != -1 || errno != ENOENT) {
        return 87;
    }
    if (readlink(link_path, link_target, sizeof(link_target) - 1) != -1 || errno != ENOENT) {
        return 56;
    }
    char maps_path[64]{};
    if (!format_pid_subpath(maps_path, sizeof(maps_path), own_pid, "/maps")) {
        return 57;
    }
    auto* const mapped = mmap(reinterpret_cast<void*>(MINIOS_LAB_FS_PROC_MAP_ADDRESS), MINIOS_LAB_FS_PROC_MAP_BYTES,
                              PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED_NOREPLACE, -1, 0);
    if (mapped == MAP_FAILED) {
        return 59;
    }
    char maps[MINIOS_LAB_FS_PROC_MAPS_CAPACITY]{};
    size_t maps_length = 0;
    if (!read_status_text("/proc/self/maps", maps, sizeof(maps), maps_length)) {
        munmap(mapped, MINIOS_LAB_FS_PROC_MAP_BYTES);
        return 60;
    }
    if (!strstr(maps, "30000000-30002000 rw-p")) {
        munmap(mapped, MINIOS_LAB_FS_PROC_MAP_BYTES);
        return 61;
    }
    if (mprotect(mapped, MINIOS_LAB_FS_PROC_MAP_BYTES, PROT_READ) != 0) {
        munmap(mapped, MINIOS_LAB_FS_PROC_MAP_BYTES);
        return 62;
    }
    if (!read_status_text(maps_path, maps, sizeof(maps), maps_length)) {
        munmap(mapped, MINIOS_LAB_FS_PROC_MAP_BYTES);
        return 63;
    }
    if (!strstr(maps, "30000000-30002000 r--p")) {
        munmap(mapped, MINIOS_LAB_FS_PROC_MAP_BYTES);
        return 64;
    }
    auto vma_name_supported = true;
    if (prctl(MINIOS_LAB_FS_PROC_SET_VMA_REQUEST, MINIOS_LAB_FS_PROC_SET_VMA_ANON_NAME,
              reinterpret_cast<unsigned long>(mapped), MINIOS_LAB_FS_PROC_MAP_PAGE_BYTES,
              MINIOS_LAB_FS_PROC_VMA_NAME) != 0) {
        if (!running_minios() && errno == EINVAL) {
            vma_name_supported = false;
        } else {
            munmap(mapped, MINIOS_LAB_FS_PROC_MAP_BYTES);
            return 130;
        }
    }
    if (vma_name_supported) {
        if (!read_status_text(maps_path, maps, sizeof(maps), maps_length)) {
            munmap(mapped, MINIOS_LAB_FS_PROC_MAP_BYTES);
            return 131;
        }
        if (!maps_line_contains(maps, "30000000-30001000", MINIOS_LAB_FS_PROC_VMA_TAG)) {
            munmap(mapped, MINIOS_LAB_FS_PROC_MAP_BYTES);
            return 132;
        }
        if (maps_line_contains(maps, "30001000-30002000", MINIOS_LAB_FS_PROC_VMA_TAG)) {
            munmap(mapped, MINIOS_LAB_FS_PROC_MAP_BYTES);
            return 133;
        }
        errno = 0;
        if (prctl(MINIOS_LAB_FS_PROC_SET_VMA_REQUEST, MINIOS_LAB_FS_PROC_SET_VMA_ANON_NAME,
                  reinterpret_cast<unsigned long>(mapped) + 1, MINIOS_LAB_FS_PROC_MAP_PAGE_BYTES,
                  MINIOS_LAB_FS_PROC_VMA_NAME) != -1 ||
            errno != EINVAL) {
            munmap(mapped, MINIOS_LAB_FS_PROC_MAP_BYTES);
            return 134;
        }
        errno = 0;
        if (prctl(MINIOS_LAB_FS_PROC_SET_VMA_REQUEST, MINIOS_LAB_FS_PROC_SET_VMA_ANON_NAME,
                  reinterpret_cast<unsigned long>(mapped), MINIOS_LAB_FS_PROC_MAP_PAGE_BYTES,
                  MINIOS_LAB_FS_PROC_VMA_BAD_NAME) != -1 ||
            errno != EINVAL) {
            munmap(mapped, MINIOS_LAB_FS_PROC_MAP_BYTES);
            return 135;
        }
        char long_name[MINIOS_LAB_FS_PROC_VMA_MAX_NAME + 1]{};
        memset(long_name, 'x', MINIOS_LAB_FS_PROC_VMA_MAX_NAME);
        errno = 0;
        if (prctl(MINIOS_LAB_FS_PROC_SET_VMA_REQUEST, MINIOS_LAB_FS_PROC_SET_VMA_ANON_NAME,
                  reinterpret_cast<unsigned long>(mapped), MINIOS_LAB_FS_PROC_MAP_PAGE_BYTES, long_name) != -1 ||
            errno != EINVAL) {
            munmap(mapped, MINIOS_LAB_FS_PROC_MAP_BYTES);
            return 136;
        }
        errno = 0;
        if (prctl(MINIOS_LAB_FS_PROC_SET_VMA_REQUEST, MINIOS_LAB_FS_PROC_SET_VMA_ANON_NAME,
                  reinterpret_cast<unsigned long>(mapped), MINIOS_LAB_FS_PROC_MAP_PAGE_BYTES,
                  reinterpret_cast<const char*>(1)) != -1 ||
            errno != EFAULT) {
            munmap(mapped, MINIOS_LAB_FS_PROC_MAP_BYTES);
            return 137;
        }
        if (prctl(MINIOS_LAB_FS_PROC_SET_VMA_REQUEST, MINIOS_LAB_FS_PROC_SET_VMA_ANON_NAME,
                  reinterpret_cast<unsigned long>(mapped), MINIOS_LAB_FS_PROC_MAP_BYTES, nullptr) != 0) {
            munmap(mapped, MINIOS_LAB_FS_PROC_MAP_BYTES);
            return 138;
        }
        if (!read_status_text(maps_path, maps, sizeof(maps), maps_length)) {
            munmap(mapped, MINIOS_LAB_FS_PROC_MAP_BYTES);
            return 139;
        }
        if (strstr(maps, MINIOS_LAB_FS_PROC_VMA_TAG) != nullptr) {
            munmap(mapped, MINIOS_LAB_FS_PROC_MAP_BYTES);
            return 140;
        }
    }
    munmap(mapped, MINIOS_LAB_FS_PROC_MAP_BYTES);
    struct rlimit nofile{};
    if (getrlimit(RLIMIT_NOFILE, &nofile) != 0) {
        return 65;
    }
    char limits[1024]{};
    size_t limits_length = 0;
    if (!read_status_text("/proc/self/limits", limits, sizeof(limits), limits_length)) {
        return 66;
    }
    char value[256]{};
    if (!status_line(limits, "Max open files", value, sizeof(value))) {
        return 67;
    }
    uint64_t numbers[2]{};
    if (!parse_leading_numbers(value, numbers, 2)) {
        return 68;
    }
    if (numbers[0] != static_cast<uint64_t>(nofile.rlim_cur)) {
        return 69;
    }
    if (numbers[1] != static_cast<uint64_t>(nofile.rlim_max)) {
        return 70;
    }
    char oom[64]{};
    size_t oom_length = 0;
    if (!read_status_text("/proc/self/oom_score_adj", oom, sizeof(oom), oom_length)) {
        return 101;
    }
    if (strcmp(oom, "0\n") != 0) {
        return 102;
    }
    if (!write_text_to_path("/proc/self/oom_score_adj", "-250\n")) {
        return 103;
    }
    if (!read_status_text("/proc/self/oom_score_adj", oom, sizeof(oom), oom_length)) {
        return 104;
    }
    if (strcmp(oom, "-250\n") != 0) {
        return 105;
    }
    if (!write_text_to_path_errno("/proc/self/oom_score_adj", "1001\n", EINVAL)) {
        return 106;
    }
    if (!write_text_to_path_errno("/proc/self/oom_score_adj", "-1001\n", EINVAL)) {
        return 107;
    }
    if (!write_text_to_path_errno("/proc/self/oom_score_adj", "abc\n", EINVAL)) {
        return 108;
    }
    if (!write_text_to_path("/proc/self/oom_score_adj", "0\n")) {
        return 109;
    }
    char cmdline[256]{};
    size_t cmdline_length = 0;
    if (!read_status_text("/proc/self/cmdline", cmdline, sizeof(cmdline), cmdline_length)) {
        return 88;
    }
    constexpr char MINIOS_LAB_FS_PROC_CMD_PROCINFO[] = "/musl\0procinfo\0";
    if (cmdline_length != sizeof(MINIOS_LAB_FS_PROC_CMD_PROCINFO) - 1) {
        return 89;
    }
    if (memcmp(cmdline, MINIOS_LAB_FS_PROC_CMD_PROCINFO, cmdline_length) != 0) {
        return 89;
    }
    char pid_stat_path[64]{};
    if (!format_pid_subpath(pid_stat_path, sizeof(pid_stat_path), own_pid, "/stat")) {
        return 90;
    }
    char stats[2048]{};
    size_t stats_length = 0;
    if (!read_status_text(pid_stat_path, stats, sizeof(stats), stats_length)) {
        return 91;
    }
    uint64_t stat_pid = 0;
    char stat_state = 0;
    uint64_t stat_tail[64]{};
    size_t stat_tail_count = 0;
    if (!parse_proc_stat(stats, stat_pid, stat_state, stat_tail, stat_tail_count)) {
        return 92;
    }
    if (stat_pid != static_cast<uint64_t>(getpid()) || stat_tail_count != 49) {
        return 93;
    }
    if (stat_state == 0) {
        return 94;
    }
    if (stat_tail[0] != static_cast<uint64_t>(getppid())) {
        return 95;
    }
    if (stat_tail[1] != static_cast<uint64_t>(getpgrp())) {
        return 96;
    }
    if (stat_tail[2] != static_cast<uint64_t>(getsid(0))) {
        return 97;
    }
    if (stat_tail[16] < 1) {
        return 98;
    }
    if (stat_tail[18] < 1) {
        return 98;
    }
    if (stat_tail[19] < 4096) {
        return 98;
    }
    if (stat_tail[20] < 1) {
        return 98;
    }
    if (stat_tail[21] != ~0ULL) {
        return 98;
    }
    if (stat_tail[35] >= 64) {
        return 98;
    }
    char status_text[2048]{};
    size_t status_length = 0;
    if (!read_status_text("/proc/self/status", status_text, sizeof(status_text), status_length)) {
        return 99;
    }
    if (!status_line(status_text, "State:", value, sizeof(value)) || value[0] != stat_state) {
        return 100;
    }
    if (!status_number_equals(status_text, "Threads:", 1)) {
        return 110;
    }
    if (!status_number_equals(status_text, "NoNewPrivs:", 0)) {
        return 111;
    }
    if (!status_number_equals(status_text, "Seccomp:", 0)) {
        return 112;
    }
    if (!status_number_equals(status_text, "Seccomp_filters:", 0)) {
        return 113;
    }
    unlink(MINIOS_LAB_FS_PROC_TARGET);
    return 0;
}

int32_t procmarker() {
    char buffer[256]{};
    size_t length = 0;
    if (!read_status_text("/proc/self/cmdline", buffer, sizeof(buffer), length)) {
        return 1;
    }
    constexpr char MINIOS_LAB_FS_PROC_CMD_MARKER[] = "/musl\0procmarker\0";
    if (length != sizeof(MINIOS_LAB_FS_PROC_CMD_MARKER) - 1) {
        return 2;
    }
    if (memcmp(buffer, MINIOS_LAB_FS_PROC_CMD_MARKER, length) != 0) {
        return 3;
    }
    char stats[1024]{};
    size_t stats_length = 0;
    if (!read_status_text("/proc/self/stat", stats, sizeof(stats), stats_length)) {
        return 4;
    }
    if (!strstr(stats, " (musl) ")) {
        return 5;
    }
    if (!read_status_text("/proc/self/environ", buffer, sizeof(buffer), length)) {
        return 6;
    }
    constexpr char MINIOS_LAB_FS_PROC_ENV_MARKER[] = "MINIOS_ENV=one\0SECOND=two\0";
    if (length != sizeof(MINIOS_LAB_FS_PROC_ENV_MARKER) - 1) {
        return 7;
    }
    if (memcmp(buffer, MINIOS_LAB_FS_PROC_ENV_MARKER, length) != 0) {
        return 7;
    }
    char comm[64]{};
    size_t comm_length = 0;
    if (!read_status_text("/proc/self/comm", comm, sizeof(comm), comm_length)) {
        return 8;
    }
    if (strcmp(comm, "musl\n") != 0) {
        return 9;
    }
    char old_name[16]{};
    if (prctl(PR_GET_NAME, old_name, 0, 0, 0) != 0) {
        return 10;
    }
    if (strcmp(old_name, "musl") != 0) {
        return 11;
    }
    if (prctl(PR_SET_NAME, "markerproc", 0, 0, 0) != 0) {
        return 12;
    }
    char new_name[16]{};
    if (prctl(PR_GET_NAME, new_name, 0, 0, 0) != 0) {
        return 13;
    }
    if (strcmp(new_name, "markerproc") != 0) {
        return 14;
    }
    if (!read_status_text("/proc/self/comm", comm, sizeof(comm), comm_length)) {
        return 15;
    }
    if (strcmp(comm, "markerproc\n") != 0) {
        return 16;
    }
    if (!read_status_text("/proc/self/stat", stats, sizeof(stats), stats_length)) {
        return 17;
    }
    if (!strstr(stats, " (markerproc) ")) {
        return 18;
    }
    if (prctl(PR_GET_DUMPABLE, 0, 0, 0, 0) != 1) {
        return 19;
    }
    if (prctl(PR_GET_TIMERSLACK, 0, 0, 0, 0) != 67890) {
        return 20;
    }
    uint64_t auxv[66]{};
    if (prctl(MINIOS_LAB_FS_PROC_GET_AUXV_REQUEST, auxv, sizeof(auxv), 0, 0) != static_cast<int32_t>(sizeof(auxv))) {
        return 21;
    }
    bool pagesz = false;
    for (size_t i = 0; i + 1 < 66; i += 2) {
        if (!auxv[i]) {
            break;
        }
        if (auxv[i] == 6 && auxv[i + 1] == 4096) {
            pagesz = true;
        }
    }
    if (!pagesz) {
        return 22;
    }
    if (prctl(PR_GET_THP_DISABLE, 0, 0, 0, 0) != 1) {
        return 23;
    }
    if (prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0) {
        return 24;
    }
    char status[2048]{};
    size_t status_length = 0;
    if (!read_status_text("/proc/self/status", status, sizeof(status), status_length)) {
        return 25;
    }
    if (!status_number_equals(status, "Threads:", 1)) {
        return 26;
    }
    if (!status_number_equals(status, "NoNewPrivs:", 1)) {
        return 27;
    }
    if (!status_number_equals(status, "Seccomp:", 0)) {
        return 28;
    }
    if (!status_number_equals(status, "Seccomp_filters:", 0)) {
        return 28;
    }
    return 0;
}

int32_t procinfo_exec_marker() {
    const auto child = fork();
    if (child < 0) {
        return 90;
    }
    if (!child) {
        if (prctl(PR_SET_DUMPABLE, 0, 0, 0, 0) != 0) {
            _exit(2);
        }
        if (prctl(PR_SET_TIMERSLACK, 67890, 0, 0, 0) != 0) {
            _exit(3);
        }
        if (prctl(PR_SET_THP_DISABLE, 1, 0, 0, 0) != 0) {
            _exit(4);
        }
        const char* const args[] = {"/musl", "procmarker", nullptr};
        const char* const environment[] = {"MINIOS_ENV=one", "SECOND=two", nullptr};
        execve("/musl", const_cast<char* const*>(args), const_cast<char* const*>(environment));
        _exit(1);
    }
    int32_t status = 0;
    if (waitpid(child, &status, 0) != child) {
        return 91;
    }
    if (!WIFEXITED(status)) {
        return 92;
    }
    if (WEXITSTATUS(status) != 0) {
        return 93 + WEXITSTATUS(status);
    }
    return 0;
}

volatile sig_atomic_t g_pdeath_received = 0;

void procinfo_pdeath_handler(int32_t) {
    g_pdeath_received = 1;
}

bool wait_pdeath_signal(int32_t timeout_ms) {
    timespec start{};
    if (clock_gettime(CLOCK_MONOTONIC, &start) != 0) {
        return false;
    }
    while (!g_pdeath_received) {
        timespec now{};
        if (clock_gettime(CLOCK_MONOTONIC, &now) != 0) {
            return false;
        }
        const auto elapsed_ms = (now.tv_sec - start.tv_sec) * 1000 + (now.tv_nsec - start.tv_nsec) / 1000000LL;
        if (elapsed_ms >= timeout_ms) {
            return false;
        }
        sched_yield();
    }
    return true;
}

int32_t procinfo_pdeathsig_grandchild(int ready_fd, int ack_fd) {
    struct sigaction action{};
    action.sa_handler = procinfo_pdeath_handler;
    sigemptyset(&action.sa_mask);
    if (sigaction(SIGUSR1, &action, nullptr) != 0) {
        return 1;
    }
    if (prctl(PR_SET_PDEATHSIG, SIGUSR1, 0, 0, 0) != 0) {
        return 2;
    }
    int reported = 0;
    if (prctl(PR_GET_PDEATHSIG, &reported, 0, 0, 0) != 0) {
        return 3;
    }
    if (reported != SIGUSR1) {
        return 4;
    }
    const char ready = 'r';
    if (write(ready_fd, &ready, 1) != 1) {
        return 5;
    }
    close(ready_fd);
    const auto received = wait_pdeath_signal(1000);
    const char result = received ? '1' : '0';
    if (write(ack_fd, &result, 1) != 1) {
        return 6;
    }
    close(ack_fd);
    return received ? 0 : 7;
}

int32_t procinfo_pdeathsig() {
    int ready[2]{};
    int ack[2]{};
    if (pipe(ready) != 0) {
        return 1;
    }
    if (pipe(ack) != 0) {
        close(ready[0]);
        close(ready[1]);
        return 1;
    }
    const auto middle = fork();
    if (middle < 0) {
        close(ready[0]);
        close(ready[1]);
        close(ack[0]);
        close(ack[1]);
        return 2;
    }
    if (!middle) {
        close(ack[0]);
        const auto grandchild = fork();
        if (grandchild < 0) {
            _exit(3);
        }
        if (!grandchild) {
            close(ready[0]);
            _exit(procinfo_pdeathsig_grandchild(ready[1], ack[1]));
        }
        close(ready[1]);
        close(ack[1]);
        char byte = 0;
        if (read(ready[0], &byte, 1) != 1 || byte != 'r') {
            _exit(4);
        }
        close(ready[0]);
        _exit(0);
    }
    close(ready[0]);
    close(ready[1]);
    close(ack[1]);
    int32_t middle_status = 0;
    if (waitpid(middle, &middle_status, 0) != middle) {
        close(ack[0]);
        return 5;
    }
    char byte = 0;
    const auto got = read(ack[0], &byte, 1);
    close(ack[0]);
    if (got != 1) {
        return 6;
    }
    if (!WIFEXITED(middle_status) || WEXITSTATUS(middle_status) != 0) {
        return 7;
    }
    return byte == '1' ? 0 : 8;
}

bool decimal_whitespace(char value) {
    if (value == ' ' || value == '\t') {
        return true;
    }
    return value == '\n';
}

bool parse_decimal_fields(const char* text, uint64_t* values, size_t count) {
    const char* p = text;
    for (size_t i = 0; i < count; ++i) {
        while (decimal_whitespace(*p)) {
            ++p;
        }
        if (*p < '0' || *p > '9') {
            return false;
        }
        uint64_t value = 0;
        while (*p >= '0' && *p <= '9') {
            value = value * 10 + static_cast<uint64_t>(*p - '0');
            ++p;
        }
        values[i] = value;
    }
    while (decimal_whitespace(*p)) {
        ++p;
    }
    return *p == '\0';
}

int32_t procinfo_misc_prctls() {
    if (prctl(PR_GET_TIMING, 0, 0, 0, 0) != 0) {
        return 1;
    }
    if (prctl(PR_SET_TIMING, 1, 0, 0, 0) != -1 || errno != EINVAL) {
        return 2;
    }
    if (prctl(PR_SET_TIMING, 0, 0, 0, 0) != 0) {
        return 3;
    }
    if (prctl(PR_GET_SECCOMP, 0, 0, 0, 0) != 0) {
        return 4;
    }
    if (prctl(PR_GET_THP_DISABLE, 0, 0, 0, 0) != 0) {
        return 5;
    }
    if (prctl(PR_GET_THP_DISABLE, 1, 0, 0, 0) != -1 || errno != EINVAL) {
        return 6;
    }
    if (prctl(PR_SET_THP_DISABLE, 1, 0, 0, 0) != 0) {
        return 7;
    }
    if (prctl(PR_GET_THP_DISABLE, 0, 0, 0, 0) != 1) {
        return 8;
    }
    const auto child = fork();
    if (child < 0) {
        return 9;
    }
    if (!child) {
        _exit(prctl(PR_GET_THP_DISABLE, 0, 0, 0, 0) == 1 ? 0 : 10);
    }
    int32_t status = 0;
    if (waitpid(child, &status, 0) != child) {
        return 11;
    }
    if (!WIFEXITED(status) || WEXITSTATUS(status) != 0) {
        return 12;
    }
    if (prctl(PR_SET_THP_DISABLE, 0, 0, 0, 0) != 0) {
        return 13;
    }
    if (prctl(PR_GET_THP_DISABLE, 0, 0, 0, 0) != 0) {
        return 14;
    }
    if (prctl(PR_GET_IO_FLUSHER, 0, 0, 0, 0) != 0) {
        return 15;
    }
    if (prctl(PR_SET_IO_FLUSHER, 1, 0, 0, 0) != 0) {
        return 16;
    }
    if (prctl(PR_GET_IO_FLUSHER, 0, 0, 0, 0) != 1) {
        return 17;
    }
    if (prctl(PR_SET_IO_FLUSHER, 2, 0, 0, 0) != -1 || errno != EINVAL) {
        return 18;
    }
    if (prctl(PR_SET_IO_FLUSHER, 0, 0, 0, 0) != 0) {
        return 19;
    }
    if (prctl(PR_GET_IO_FLUSHER, 0, 0, 0, 0) != 0) {
        return 20;
    }
    if (prctl(PR_GET_IO_FLUSHER, 1, 0, 0, 0) != -1 || errno != EINVAL) {
        return 21;
    }
    return 0;
}

bool valid_coredump_filter_text(const char* text, size_t length) {
    if (length != 9 || text[8] != '\n') {
        return false;
    }
    for (size_t i = 0; i < 8; ++i) {
        const auto ch = text[i];
        const auto digit = (ch >= '0' && ch <= '9') || (ch >= 'a' && ch <= 'f');
        if (!digit) {
            return false;
        }
    }
    return true;
}

constexpr char MINIOS_LAB_FS_CORE_PATTERN_PATH[] = "/proc/sys/kernel/core_pattern";
constexpr char MINIOS_LAB_FS_CORE_USES_PID_PATH[] = "/proc/sys/kernel/core_uses_pid";
constexpr char MINIOS_LAB_FS_CORE_PATTERN_LINE[] = "/tmp/abi/core.%p.%s.%e\n";
constexpr char MINIOS_LAB_FS_CORE_USES_PID_PATTERN_LINE[] = "/tmp/abi/upid.%s.%e\n";
constexpr char MINIOS_LAB_FS_CORE_MARKER[] = "MINIOS-CORE-MARKER";
constexpr uint16_t MINIOS_LAB_FS_ELF_ET_CORE = 4;
constexpr uint16_t MINIOS_LAB_FS_ELF_MACHINE_RISCV = 243;
constexpr uint16_t MINIOS_LAB_FS_ELF_PT_LOAD = 1;
constexpr uint16_t MINIOS_LAB_FS_ELF_PT_NOTE = 4;
constexpr uint32_t MINIOS_LAB_FS_ELF_NOTE_PRSTATUS = 1;
constexpr uint32_t MINIOS_LAB_FS_ELF_NOTE_FPREGSET = 2;
constexpr uint32_t MINIOS_LAB_FS_ELF_NOTE_PRPSINFO = 3;
constexpr uint32_t MINIOS_LAB_FS_ELF_NOTE_AUXV = 6;
constexpr uint32_t MINIOS_LAB_FS_ELF_NOTE_SIGINFO = 0x53494749U;
constexpr uint32_t MINIOS_LAB_FS_ELF_NOTE_NT_FILE = 0x46494C45U;
constexpr uint32_t MINIOS_LAB_FS_ELF_FPREGSET_BYTES = 264;
constexpr uint32_t MINIOS_LAB_FS_ELF_SIGINFO_BYTES = 128;
constexpr char MINIOS_LAB_FS_CORE_NT_FILE_PATH[] = "/tmp/abi/core-nt-file";
constexpr char MINIOS_LAB_FS_CORE_PIPE_PATTERN_LINE[] =
    "|/musl corehelper /tmp/abi/core-pipe-core /tmp/abi/core-pipe-done %p %s\n";
constexpr char MINIOS_LAB_FS_CORE_PIPE_CORE_PATH[] = "/tmp/abi/core-pipe-core";
constexpr char MINIOS_LAB_FS_CORE_PIPE_DONE_PATH[] = "/tmp/abi/core-pipe-done";
constexpr char MINIOS_LAB_FS_CORE_DYN_PATTERN_LINE[] =
    "|/dyn corehelper /tmp/abi/core-dyn-core /tmp/abi/core-dyn-done %p %s\n";
constexpr char MINIOS_LAB_FS_CORE_DYN_CORE_PATH[] = "/tmp/abi/core-dyn-core";
constexpr char MINIOS_LAB_FS_CORE_DYN_DONE_PATH[] = "/tmp/abi/core-dyn-done";
constexpr char MINIOS_LAB_FS_CORE_DYN_DONE_TEXT[] = "dynamic-helper\n";
constexpr int32_t MINIOS_LAB_FS_CORE_PIPE_POLL_NS = 1000000;
constexpr int32_t MINIOS_LAB_FS_CORE_PIPE_WAIT_ITERATIONS = 2000;
constexpr int32_t MINIOS_LAB_FS_CORE_PIPE_ARG_COUNT = 6;
constexpr uint32_t MINIOS_LAB_FS_CORE_NT_FILE_PAGES = 3;
constexpr uint64_t MINIOS_LAB_FS_CORE_NT_FILE_BYTES = static_cast<uint64_t>(MINIOS_LAB_FS_CORE_NT_FILE_PAGES) * 4096ULL;
constexpr uint32_t MINIOS_LAB_FS_CORE_NT_FILE_MAX_ENTRIES = 64;
constexpr uint32_t MINIOS_LAB_FS_CORE_NT_FILE_HEADER_BYTES = 16;
constexpr uint32_t MINIOS_LAB_FS_CORE_NT_FILE_ENTRY_BYTES = 24;
constexpr uint64_t MINIOS_LAB_FS_ELF_FP_MARKER = 0x3FF0000000000000ULL;
constexpr uint32_t MINIOS_LAB_FS_CORE_MULTITHREAD_SCENARIO = 3;
constexpr uint32_t MINIOS_LAB_FS_ELF_NOTES_REQUIRED = (1U << MINIOS_LAB_FS_ELF_NOTE_PRSTATUS) |
                                                      (1U << MINIOS_LAB_FS_ELF_NOTE_PRPSINFO) |
                                                      (1U << MINIOS_LAB_FS_ELF_NOTE_AUXV);
constexpr int32_t MINIOS_LAB_FS_CORE_FILTER_ZERO = 1;
constexpr int32_t MINIOS_LAB_FS_CORE_NOT_DUMPABLE = 1;
constexpr char MINIOS_LAB_FS_VERSION_PATH[] = "/proc/version";
constexpr char MINIOS_LAB_FS_VERSION_MINIOS[] = "-minios";
constexpr char MINIOS_LAB_FS_CORE_SOCKET_PATH[] = "/tmp/abi/core-socket";
constexpr char MINIOS_LAB_FS_CORE_SOCKET_PATTERN[] = "@/tmp/abi/core-socket\n";
constexpr char MINIOS_LAB_FS_CORE_SOCKET_CORE_PATH[] = "/tmp/abi/core-socket-core";
constexpr char MINIOS_LAB_FS_CORE_SOCKET_REQ_PATH[] = "/tmp/abi/core-socket-req";
constexpr char MINIOS_LAB_FS_CORE_SOCKET_REQ_PATTERN[] = "@@/tmp/abi/core-socket-req\n";
constexpr char MINIOS_LAB_FS_CORE_SOCKET_REQ_CORE_PATH[] = "/tmp/abi/core-socket-req-core";
constexpr char MINIOS_LAB_FS_CORE_SOCKET_INVALID_DOTDOT[] = "@/tmp/abi/../core-socket\n";
constexpr char MINIOS_LAB_FS_CORE_SOCKET_INVALID_RELATIVE[] = "@relative-socket\n";
constexpr char MINIOS_LAB_FS_CORE_SOCKET_INVALID_SPACE[] = "@/tmp/abi/core socket\n";
constexpr uint32_t MINIOS_LAB_FS_CORE_SOCKET_AF_UNIX = 1;
constexpr uint32_t MINIOS_LAB_FS_CORE_SOCKET_STREAM = 1;
constexpr int32_t MINIOS_LAB_FS_CORE_SOCKET_BACKLOG = 1;
constexpr uint32_t MINIOS_LAB_FS_CORE_SOCKET_REQ_BYTES = 32;
constexpr uint32_t MINIOS_LAB_FS_CORE_SOCKET_ACK_BYTES = 24;
constexpr uint32_t MINIOS_LAB_FS_CORE_SOCKET_BAD_ACK_BYTES = 8;
constexpr uint32_t MINIOS_LAB_FS_CORE_SOCKET_MASK_KERNEL = 1U << 0;
constexpr uint32_t MINIOS_LAB_FS_CORE_SOCKET_MASK_USERSPACE = 1U << 1;
constexpr uint32_t MINIOS_LAB_FS_CORE_SOCKET_MASK_REJECT = 1U << 2;
constexpr uint32_t MINIOS_LAB_FS_CORE_SOCKET_MASK_WAIT = 1U << 3;
constexpr uint32_t MINIOS_LAB_FS_CORE_SOCKET_MASK_MEMORY_TYPES = 1U << 6;
constexpr uint32_t MINIOS_LAB_FS_CORE_SOCKET_MASK_REQUIRED =
    MINIOS_LAB_FS_CORE_SOCKET_MASK_KERNEL | MINIOS_LAB_FS_CORE_SOCKET_MASK_USERSPACE |
    MINIOS_LAB_FS_CORE_SOCKET_MASK_REJECT | MINIOS_LAB_FS_CORE_SOCKET_MASK_WAIT |
    MINIOS_LAB_FS_CORE_SOCKET_MASK_MEMORY_TYPES;
constexpr uint32_t MINIOS_LAB_FS_CORE_SOCKET_MARK_REQACK = 0;
constexpr uint32_t MINIOS_LAB_FS_CORE_SOCKET_MARK_MINSIZE = 1;
constexpr uint32_t MINIOS_LAB_FS_CORE_SOCKET_MEMORY_TYPES_MASK = 0x1FFU;
constexpr uint32_t MINIOS_LAB_FS_CORE_SOCKET_IO_BUFFER_BYTES = 512;
constexpr uint32_t MINIOS_LAB_FS_CORE_SOCKET_MODE = 0600;

struct LabCoreElfHeader {
    uint8_t ident[16];
    uint16_t type;
    uint16_t machine;
    uint32_t version;
    uint64_t entry;
    uint64_t phoff;
    uint64_t shoff;
    uint32_t flags;
    uint16_t ehsize;
    uint16_t phentsize;
    uint16_t phnum;
    uint16_t shentsize;
    uint16_t shnum;
    uint16_t shstrndx;
};
static_assert(sizeof(LabCoreElfHeader) == 64);

struct LabCorePhdr {
    uint32_t type;
    uint32_t flags;
    uint64_t offset;
    uint64_t vaddr;
    uint64_t paddr;
    uint64_t filesz;
    uint64_t memsz;
    uint64_t align;
};
static_assert(sizeof(LabCorePhdr) == 56);

struct LabCoreNoteHeader {
    uint32_t namesz;
    uint32_t descsz;
    uint32_t type;
};
static_assert(sizeof(LabCoreNoteHeader) == 12);

struct LabCoreSocketRequest {
    uint32_t size;
    uint32_t size_ack;
    uint64_t mask;
    uint64_t memory_types;
    uint64_t memory_types_mask;
};
static_assert(sizeof(LabCoreSocketRequest) == MINIOS_LAB_FS_CORE_SOCKET_REQ_BYTES);

struct LabCoreSocketAck {
    uint32_t size;
    uint32_t spare;
    uint64_t mask;
    uint64_t memory_types;
};
static_assert(sizeof(LabCoreSocketAck) == MINIOS_LAB_FS_CORE_SOCKET_ACK_BYTES);

bool read_file_at(int fd, uint64_t offset, void* buffer, size_t size) {
    if (lseek(fd, static_cast<off_t>(offset), SEEK_SET) != static_cast<off_t>(offset)) {
        return false;
    }
    size_t done = 0;
    while (done < size) {
        const auto count = read(fd, static_cast<char*>(buffer) + done, size - done);
        if (count <= 0) {
            return false;
        }
        done += static_cast<size_t>(count);
    }
    return true;
}

uint8_t lab_core_file_byte(uint32_t page, uint32_t offset) {
    return static_cast<uint8_t>((page * 53U + offset * 17U + 0x5AU) & 0xFFU);
}

bool write_core_file_pattern(const char* path) {
    const auto fd = open(path, O_WRONLY);
    if (fd < 0) {
        return false;
    }
    uint8_t buffer[256]{};
    for (uint32_t page = 0; page < MINIOS_LAB_FS_CORE_NT_FILE_PAGES; ++page) {
        for (uint32_t chunk = 0; chunk < 4096U; chunk += sizeof(buffer)) {
            for (size_t i = 0; i < sizeof(buffer); ++i) {
                buffer[i] = lab_core_file_byte(page, chunk + static_cast<uint32_t>(i));
            }
            size_t written = 0;
            while (written < sizeof(buffer)) {
                const auto count = write(fd, buffer + written, sizeof(buffer) - written);
                if (count <= 0) {
                    close(fd);
                    return false;
                }
                written += static_cast<size_t>(count);
            }
        }
    }
    close(fd);
    return true;
}

bool verify_core_file_mapping_data(const char* path, uint64_t mapping_address) {
    const auto fd = open(path, O_RDONLY);
    if (fd < 0) {
        return false;
    }
    LabCoreElfHeader header{};
    if (!read_file_at(fd, 0, &header, sizeof(header)) || header.phoff != sizeof(header)) {
        close(fd);
        return false;
    }
    for (uint16_t i = 0; i < header.phnum; ++i) {
        LabCorePhdr phdr{};
        if (!read_file_at(fd, header.phoff + static_cast<uint64_t>(i) * sizeof(phdr), &phdr, sizeof(phdr))) {
            close(fd);
            return false;
        }
        if (phdr.type != MINIOS_LAB_FS_ELF_PT_LOAD) {
            continue;
        }
        if (mapping_address < phdr.vaddr ||
            mapping_address + MINIOS_LAB_FS_CORE_NT_FILE_BYTES > phdr.vaddr + phdr.filesz) {
            continue;
        }
        const auto base = phdr.offset + (mapping_address - phdr.vaddr);
        uint8_t buffer[256]{};
        bool matches = true;
        for (uint32_t page = 0; page < MINIOS_LAB_FS_CORE_NT_FILE_PAGES && matches; ++page) {
            for (uint32_t chunk = 0; chunk < 4096U && matches; chunk += sizeof(buffer)) {
                const auto offset = base + static_cast<uint64_t>(page) * 4096ULL + chunk;
                if (!read_file_at(fd, offset, buffer, sizeof(buffer))) {
                    matches = false;
                    break;
                }
                for (size_t j = 0; j < sizeof(buffer); ++j) {
                    if (buffer[j] != lab_core_file_byte(page, chunk + static_cast<uint32_t>(j))) {
                        matches = false;
                        break;
                    }
                }
            }
        }
        close(fd);
        return matches;
    }
    close(fd);
    return false;
}

int32_t verify_core_file(const char* path, uint64_t marker_address, bool expect_marker, int32_t expected_signal,
                         bool expect_fp_marker) {
    const auto fd = open(path, O_RDONLY);
    if (fd < 0) {
        return 1;
    }
    LabCoreElfHeader header{};
    if (!read_file_at(fd, 0, &header, sizeof(header))) {
        close(fd);
        return 2;
    }
    if (header.ident[0] != 0x7f || header.ident[1] != 'E') {
        close(fd);
        return 3;
    }
    if (header.ident[2] != 'L' || header.ident[3] != 'F') {
        close(fd);
        return 3;
    }
    if (header.ident[4] != 2 || header.ident[5] != 1) {
        close(fd);
        return 3;
    }
    if (header.ident[6] != 1) {
        close(fd);
        return 3;
    }
    if (header.type != MINIOS_LAB_FS_ELF_ET_CORE || header.machine != MINIOS_LAB_FS_ELF_MACHINE_RISCV) {
        close(fd);
        return 4;
    }
    if (header.version != 1 || header.phoff != sizeof(header)) {
        close(fd);
        return 4;
    }
    if (header.phentsize != sizeof(LabCorePhdr) || !header.phnum) {
        close(fd);
        return 4;
    }
    if (header.phnum > 256) {
        close(fd);
        return 4;
    }
    uint32_t note_types = 0;
    bool marker_matches = false;
    bool fpregs_seen = false;
    bool fp_marker_matches = false;
    bool siginfo_seen = false;
    bool siginfo_matches = false;
    bool nt_file_seen = false;
    bool nt_file_matches = false;
    for (uint16_t i = 0; i < header.phnum; ++i) {
        LabCorePhdr phdr{};
        if (!read_file_at(fd, header.phoff + static_cast<uint64_t>(i) * sizeof(LabCorePhdr), &phdr, sizeof(phdr))) {
            close(fd);
            return 5;
        }
        if (phdr.type == MINIOS_LAB_FS_ELF_PT_NOTE) {
            uint64_t position = 0;
            while (position + sizeof(LabCoreNoteHeader) <= phdr.filesz) {
                LabCoreNoteHeader note{};
                if (!read_file_at(fd, phdr.offset + position, &note, sizeof(note))) {
                    close(fd);
                    return 6;
                }
                const uint64_t name_bytes = (static_cast<uint64_t>(note.namesz) + 3) & ~3ULL;
                const uint64_t desc_bytes = (static_cast<uint64_t>(note.descsz) + 3) & ~3ULL;
                if (name_bytes > phdr.filesz - position - sizeof(note)) {
                    close(fd);
                    return 7;
                }
                if (desc_bytes > phdr.filesz - position - sizeof(note) - name_bytes) {
                    close(fd);
                    return 8;
                }
                if (note.type == MINIOS_LAB_FS_ELF_NOTE_PRSTATUS) {
                    note_types |= 1U << MINIOS_LAB_FS_ELF_NOTE_PRSTATUS;
                } else if (note.type == MINIOS_LAB_FS_ELF_NOTE_PRPSINFO) {
                    note_types |= 1U << MINIOS_LAB_FS_ELF_NOTE_PRPSINFO;
                } else if (note.type == MINIOS_LAB_FS_ELF_NOTE_AUXV) {
                    note_types |= 1U << MINIOS_LAB_FS_ELF_NOTE_AUXV;
                } else if (note.type == MINIOS_LAB_FS_ELF_NOTE_FPREGSET) {
                    if (note.descsz != MINIOS_LAB_FS_ELF_FPREGSET_BYTES) {
                        close(fd);
                        return 12;
                    }
                    uint64_t fp0 = 0;
                    const auto desc_offset = phdr.offset + position + sizeof(note) + name_bytes;
                    if (!read_file_at(fd, desc_offset, &fp0, sizeof(fp0))) {
                        close(fd);
                        return 12;
                    }
                    fpregs_seen = true;
                    if (fp0 == MINIOS_LAB_FS_ELF_FP_MARKER) {
                        fp_marker_matches = true;
                    }
                } else if (note.type == MINIOS_LAB_FS_ELF_NOTE_SIGINFO) {
                    if (note.descsz != MINIOS_LAB_FS_ELF_SIGINFO_BYTES) {
                        close(fd);
                        return 13;
                    }
                    int32_t signo = 0;
                    const auto desc_offset = phdr.offset + position + sizeof(note) + name_bytes;
                    if (!read_file_at(fd, desc_offset, &signo, sizeof(signo))) {
                        close(fd);
                        return 13;
                    }
                    siginfo_seen = true;
                    if (signo == expected_signal) {
                        siginfo_matches = true;
                    }
                } else if (note.type == MINIOS_LAB_FS_ELF_NOTE_NT_FILE) {
                    constexpr size_t MINIOS_LAB_FS_CORE_NT_FILE_BUFFER_BYTES = 4096;
                    if (note.descsz < MINIOS_LAB_FS_CORE_NT_FILE_HEADER_BYTES ||
                        note.descsz > MINIOS_LAB_FS_CORE_NT_FILE_BUFFER_BYTES) {
                        close(fd);
                        return 17;
                    }
                    uint8_t data[MINIOS_LAB_FS_CORE_NT_FILE_BUFFER_BYTES]{};
                    const auto desc_offset = phdr.offset + position + sizeof(note) + name_bytes;
                    if (!read_file_at(fd, desc_offset, data, note.descsz)) {
                        close(fd);
                        return 17;
                    }
                    uint64_t count = 0;
                    uint64_t pagesize = 0;
                    memcpy(&count, data, sizeof(count));
                    memcpy(&pagesize, data + sizeof(count), sizeof(pagesize));
                    const auto tables = count * MINIOS_LAB_FS_CORE_NT_FILE_ENTRY_BYTES;
                    if (count == 0) {
                        close(fd);
                        return 17;
                    }
                    if (count > MINIOS_LAB_FS_CORE_NT_FILE_MAX_ENTRIES) {
                        close(fd);
                        return 17;
                    }
                    if (tables > note.descsz - MINIOS_LAB_FS_CORE_NT_FILE_HEADER_BYTES) {
                        close(fd);
                        return 17;
                    }
                    if (pagesize != 4096) {
                        close(fd);
                        return 17;
                    }
                    nt_file_seen = true;
                    size_t name_offset = MINIOS_LAB_FS_CORE_NT_FILE_HEADER_BYTES + static_cast<size_t>(tables);
                    for (uint64_t entry = 0; entry < count; ++entry) {
                        const auto entry_offset = MINIOS_LAB_FS_CORE_NT_FILE_HEADER_BYTES +
                                                  static_cast<size_t>(entry) * MINIOS_LAB_FS_CORE_NT_FILE_ENTRY_BYTES;
                        uint64_t fields[3]{};
                        memcpy(fields, data + entry_offset, sizeof(fields));
                        if (name_offset >= note.descsz) {
                            close(fd);
                            return 17;
                        }
                        const char* name = reinterpret_cast<const char*>(data + name_offset);
                        size_t name_length = 0;
                        while (name_offset + name_length < note.descsz && name[name_length]) {
                            ++name_length;
                        }
                        if (name_offset + name_length >= note.descsz) {
                            close(fd);
                            return 17;
                        }
                        if (strcmp(name, MINIOS_LAB_FS_CORE_NT_FILE_PATH) == 0) {
                            if (fields[1] > fields[0] && fields[2] == 0) {
                                if (fields[1] - fields[0] >= MINIOS_LAB_FS_CORE_NT_FILE_BYTES) {
                                    nt_file_matches = true;
                                }
                            }
                        }
                        name_offset += name_length + 1;
                    }
                }
                position += sizeof(note) + name_bytes + desc_bytes;
            }
        } else if (phdr.type == MINIOS_LAB_FS_ELF_PT_LOAD) {
            if (marker_address < phdr.vaddr || marker_address >= phdr.vaddr + phdr.filesz) {
                continue;
            }
            char bytes[sizeof(MINIOS_LAB_FS_CORE_MARKER)]{};
            const auto offset = phdr.offset + (marker_address - phdr.vaddr);
            if (!read_file_at(fd, offset, bytes, sizeof(MINIOS_LAB_FS_CORE_MARKER))) {
                close(fd);
                return 9;
            }
            if (memcmp(bytes, MINIOS_LAB_FS_CORE_MARKER, sizeof(MINIOS_LAB_FS_CORE_MARKER)) == 0) {
                marker_matches = true;
            }
        }
    }
    close(fd);
    if (note_types != MINIOS_LAB_FS_ELF_NOTES_REQUIRED) {
        return 10;
    }
    if (expect_marker != marker_matches) {
        return 11;
    }
    if (!fpregs_seen || !siginfo_seen) {
        return 14;
    }
    if (!siginfo_matches) {
        return 15;
    }
    if (expect_fp_marker != fp_marker_matches) {
        return 16;
    }
    if (!nt_file_seen) {
        return 17;
    }
    if (!nt_file_matches) {
        return 18;
    }
    return 0;
}

bool append_decimal(char* out, size_t capacity, size_t& used, uint32_t value) {
    char digits[16]{};
    size_t count = 0;
    do {
        digits[count++] = static_cast<char>('0' + value % 10);
        value /= 10;
    } while (value);
    if (used + count + 1 > capacity) {
        return false;
    }
    for (size_t i = 0; i < count; ++i) {
        out[used++] = digits[count - 1 - i];
    }
    out[used] = '\0';
    return true;
}

bool format_core_path(char* out, size_t capacity, uint32_t pid, uint32_t signal) {
    constexpr char MINIOS_LAB_FS_CORE_PATH_PREFIX[] = "/tmp/abi/core.";
    constexpr char MINIOS_LAB_FS_CORE_PATH_SUFFIX[] = ".corechild";
    size_t used = 0;
    if (sizeof(MINIOS_LAB_FS_CORE_PATH_PREFIX) > capacity) {
        return false;
    }
    memcpy(out, MINIOS_LAB_FS_CORE_PATH_PREFIX, sizeof(MINIOS_LAB_FS_CORE_PATH_PREFIX) - 1);
    used = sizeof(MINIOS_LAB_FS_CORE_PATH_PREFIX) - 1;
    out[used] = '\0';
    if (!append_decimal(out, capacity, used, pid) || used + 1 >= capacity) {
        return false;
    }
    out[used++] = '.';
    out[used] = '\0';
    if (!append_decimal(out, capacity, used, signal) || used + sizeof(MINIOS_LAB_FS_CORE_PATH_SUFFIX) > capacity) {
        return false;
    }
    memcpy(out + used, MINIOS_LAB_FS_CORE_PATH_SUFFIX, sizeof(MINIOS_LAB_FS_CORE_PATH_SUFFIX));
    return true;
}

bool format_uses_pid_core_path(char* out, size_t capacity, uint32_t pid) {
    constexpr char MINIOS_LAB_FS_CORE_USES_PID_PATH_PREFIX[] = "/tmp/abi/upid.6.corechild.";
    if (sizeof(MINIOS_LAB_FS_CORE_USES_PID_PATH_PREFIX) > capacity) {
        return false;
    }
    memcpy(out, MINIOS_LAB_FS_CORE_USES_PID_PATH_PREFIX, sizeof(MINIOS_LAB_FS_CORE_USES_PID_PATH_PREFIX) - 1);
    size_t used = sizeof(MINIOS_LAB_FS_CORE_USES_PID_PATH_PREFIX) - 1;
    out[used] = '\0';
    return append_decimal(out, capacity, used, pid);
}

volatile int32_t g_lab_coredump_worker_stage = 0;

void* lab_coredump_worker(void* raw) {
    const auto read_fd = *static_cast<int32_t*>(raw);
    g_lab_coredump_worker_stage = 1;
    char byte = 0;
    (void)read(read_fd, &byte, 1);
    return nullptr;
}

void procinfo_coredump_file_mapping_child(int ready_fd, int go_fd) {
    if (prctl(PR_SET_NAME, "corechild", 0, 0, 0) != 0) {
        _exit(1);
    }
    if (!write_text_to_path("/proc/self/coredump_filter", "0x37\n")) {
        _exit(2);
    }
    const auto mapping_fd = open(MINIOS_LAB_FS_CORE_NT_FILE_PATH, O_RDONLY);
    if (mapping_fd < 0) {
        _exit(3);
    }
    const auto* const mapping = mmap(nullptr, MINIOS_LAB_FS_CORE_NT_FILE_BYTES, PROT_READ, MAP_PRIVATE, mapping_fd, 0);
    close(mapping_fd);
    if (mapping == MAP_FAILED) {
        _exit(4);
    }
    const auto address = static_cast<uint64_t>(reinterpret_cast<uintptr_t>(mapping));
    if (write(ready_fd, &address, sizeof(address)) != static_cast<ssize_t>(sizeof(address))) {
        _exit(5);
    }
    char go = 0;
    if (read(go_fd, &go, 1) != 1) {
        _exit(6);
    }
    *reinterpret_cast<volatile int*>(0) = 1;
    _exit(7);
}

void procinfo_coredump_child(int ready_fd, int filter_zero, int not_dumpable, int abort_self, int multithread) {
    if (prctl(PR_SET_NAME, "corechild", 0, 0, 0) != 0) {
        _exit(1);
    }
    if (not_dumpable && prctl(PR_SET_DUMPABLE, 0, 0, 0, 0) != 0) {
        _exit(2);
    }
    if (filter_zero && !write_text_to_path("/proc/self/coredump_filter", "0\n")) {
        _exit(3);
    }
    const auto mapping_fd = open(MINIOS_LAB_FS_CORE_NT_FILE_PATH, O_RDONLY);
    if (mapping_fd < 0) {
        _exit(11);
    }
    const auto* const file_mapping =
        mmap(nullptr, MINIOS_LAB_FS_CORE_NT_FILE_BYTES, PROT_READ, MAP_PRIVATE, mapping_fd, 0);
    close(mapping_fd);
    if (file_mapping == MAP_FAILED) {
        _exit(12);
    }
    (void)file_mapping;
    auto* const page = mmap(nullptr, 4096, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (page == MAP_FAILED) {
        _exit(4);
    }
    memcpy(page, MINIOS_LAB_FS_CORE_MARKER, sizeof(MINIOS_LAB_FS_CORE_MARKER));
    const auto address = static_cast<uint64_t>(reinterpret_cast<uintptr_t>(page));
    if (multithread) {
        int32_t worker_pipe[2]{};
        if (pipe(worker_pipe) != 0) {
            _exit(8);
        }
        g_lab_coredump_worker_stage = 0;
        pthread_t worker{};
        if (pthread_create(&worker, nullptr, lab_coredump_worker, &worker_pipe[0]) != 0) {
            _exit(9);
        }
        for (int32_t attempt = 0; attempt < 1000000 && g_lab_coredump_worker_stage == 0; ++attempt) {
            sched_yield();
        }
        if (g_lab_coredump_worker_stage == 0) {
            _exit(10);
        }
    }
    if (write(ready_fd, &address, sizeof(address)) != static_cast<ssize_t>(sizeof(address))) {
        _exit(5);
    }
    if (abort_self) {
        raise(SIGABRT);
        _exit(7);
    }
    const auto fp_marker = MINIOS_LAB_FS_ELF_FP_MARKER;
    asm volatile("fmv.d.x f0, %0" : : "r"(fp_marker) : "f0");
    *reinterpret_cast<volatile int*>(0) = 1;
    _exit(6);
}

bool running_minios() {
    char version[128]{};
    size_t length = 0;
    if (!read_status_text(MINIOS_LAB_FS_VERSION_PATH, version, sizeof(version), length)) {
        return false;
    }
    return strstr(version, MINIOS_LAB_FS_VERSION_MINIOS) != nullptr;
}

bool write_all_fd(int fd, const void* data, size_t length) {
    const auto* const bytes = static_cast<const uint8_t*>(data);
    size_t done = 0;
    while (done < length) {
        const auto count = write(fd, bytes + done, length - done);
        if (count < 0 && errno == EINTR) {
            continue;
        }
        if (count <= 0) {
            return false;
        }
        done += static_cast<size_t>(count);
    }
    return true;
}

bool read_exact_fd(int fd, void* data, size_t length) {
    auto* const bytes = static_cast<uint8_t*>(data);
    size_t done = 0;
    while (done < length) {
        const auto count = read(fd, bytes + done, length - done);
        if (count < 0 && errno == EINTR) {
            continue;
        }
        if (count <= 0) {
            return false;
        }
        done += static_cast<size_t>(count);
    }
    return true;
}

int32_t create_unix_listener(const char* path) {
    unlink(path);
    const auto fd = socket(MINIOS_LAB_FS_CORE_SOCKET_AF_UNIX, MINIOS_LAB_FS_CORE_SOCKET_STREAM, 0);
    if (fd < 0) {
        return -1;
    }
    sockaddr_un address{};
    address.sun_family = MINIOS_LAB_FS_CORE_SOCKET_AF_UNIX;
    const auto path_length = strlen(path);
    if (path_length + 1 > sizeof(address.sun_path)) {
        close(fd);
        return -1;
    }
    memcpy(address.sun_path, path, path_length + 1);
    if (bind(fd, reinterpret_cast<const sockaddr*>(&address), sizeof(address)) != 0) {
        close(fd);
        return -1;
    }
    if (listen(fd, MINIOS_LAB_FS_CORE_SOCKET_BACKLOG) != 0) {
        close(fd);
        unlink(path);
        return -1;
    }
    return fd;
}

int32_t receive_core_stream(int conn, const char* core_path) {
    const auto core_fd = open(core_path, O_CREAT | O_WRONLY | O_TRUNC, MINIOS_LAB_FS_CORE_SOCKET_MODE);
    if (core_fd < 0) {
        return 1;
    }
    char buffer[MINIOS_LAB_FS_CORE_SOCKET_IO_BUFFER_BYTES]{};
    int32_t result = 0;
    for (;;) {
        const auto count = read(conn, buffer, sizeof(buffer));
        if (count < 0 && errno == EINTR) {
            continue;
        }
        if (count < 0) {
            result = 2;
            break;
        }
        if (!count) {
            break;
        }
        if (!write_all_fd(core_fd, buffer, static_cast<size_t>(count))) {
            result = 3;
            break;
        }
    }
    close(core_fd);
    return result;
}

int32_t run_core_socket_scenario(const char* socket_path, const char* pattern, const char* core_path, bool request,
                                 bool invalid_ack) {
    unlink(socket_path);
    unlink(core_path);
    if (!write_text_to_path(MINIOS_LAB_FS_CORE_PATTERN_PATH, pattern)) {
        return 1;
    }
    const auto listener = create_unix_listener(socket_path);
    if (listener < 0) {
        return 2;
    }
    int pipe_fds[2]{};
    if (pipe(pipe_fds) != 0) {
        close(listener);
        return 3;
    }
    const auto child = fork();
    if (child < 0) {
        close(pipe_fds[0]);
        close(pipe_fds[1]);
        close(listener);
        return 4;
    }
    if (!child) {
        close(pipe_fds[0]);
        procinfo_coredump_child(pipe_fds[1], 0, 0, 0, 0);
    }
    close(pipe_fds[1]);
    uint64_t address = 0;
    const auto got_address = read_exact_fd(pipe_fds[0], &address, sizeof(address));
    close(pipe_fds[0]);
    if (!got_address) {
        close(listener);
        int32_t status = 0;
        (void)waitpid(child, &status, 0);
        return 5;
    }
    sockaddr_un peer{};
    socklen_t peer_length = sizeof(peer);
    const auto conn = accept(listener, reinterpret_cast<sockaddr*>(&peer), &peer_length);
    close(listener);
    if (conn < 0) {
        int32_t status = 0;
        (void)waitpid(child, &status, 0);
        return 6;
    }
    if (request) {
        LabCoreSocketRequest req{};
        int32_t request_error = 0;
        if (!read_exact_fd(conn, &req, sizeof(req))) {
            request_error = 7;
        } else if (req.size != sizeof(req)) {
            request_error = 16;
        } else if (req.size_ack != sizeof(LabCoreSocketAck)) {
            request_error = 17;
        } else if ((req.memory_types & 1U) == 0) {
            request_error = 18;
        } else if (req.memory_types_mask != MINIOS_LAB_FS_CORE_SOCKET_MEMORY_TYPES_MASK) {
            request_error = 19;
        } else if ((req.mask & MINIOS_LAB_FS_CORE_SOCKET_MASK_REQUIRED) != MINIOS_LAB_FS_CORE_SOCKET_MASK_REQUIRED) {
            request_error = 20;
        }
        if (request_error) {
            close(conn);
            int32_t status = 0;
            (void)waitpid(child, &status, 0);
            return request_error;
        }
        if (invalid_ack) {
            const uint32_t ack_size = MINIOS_LAB_FS_CORE_SOCKET_BAD_ACK_BYTES;
            if (!write_all_fd(conn, &ack_size, sizeof(ack_size))) {
                close(conn);
                int32_t status = 0;
                (void)waitpid(child, &status, 0);
                return 8;
            }
            uint32_t mark = 0;
            const auto got_mark = read_exact_fd(conn, &mark, sizeof(mark));
            close(conn);
            int32_t status = 0;
            (void)waitpid(child, &status, 0);
            const auto core_fd = open(core_path, O_RDONLY);
            const auto absent = core_fd < 0 && errno == ENOENT;
            if (core_fd >= 0) {
                close(core_fd);
            }
            unlink(socket_path);
            unlink(core_path);
            return got_mark && mark == MINIOS_LAB_FS_CORE_SOCKET_MARK_MINSIZE && absent ? 0 : 9;
        }
        LabCoreSocketAck ack{};
        ack.size = sizeof(ack);
        ack.spare = 0;
        ack.mask = MINIOS_LAB_FS_CORE_SOCKET_MASK_KERNEL | MINIOS_LAB_FS_CORE_SOCKET_MASK_MEMORY_TYPES |
                   MINIOS_LAB_FS_CORE_SOCKET_MASK_WAIT;
        ack.memory_types = 0;
        if (!write_all_fd(conn, &ack, sizeof(ack))) {
            close(conn);
            int32_t status = 0;
            (void)waitpid(child, &status, 0);
            return 10;
        }
        uint32_t mark = 0;
        if (!read_exact_fd(conn, &mark, sizeof(mark)) || mark != MINIOS_LAB_FS_CORE_SOCKET_MARK_REQACK) {
            close(conn);
            int32_t status = 0;
            (void)waitpid(child, &status, 0);
            return 11;
        }
    }
    const auto received = receive_core_stream(conn, core_path);
    close(conn);
    int32_t status = 0;
    const auto waited = waitpid(child, &status, 0) == child;
    if (received != 0) {
        unlink(socket_path);
        unlink(core_path);
        return 11 + received;
    }
    if (!waited) {
        unlink(socket_path);
        unlink(core_path);
        return 13;
    }
    if (!WIFSIGNALED(status)) {
        unlink(socket_path);
        unlink(core_path);
        return 14;
    }
    if (WTERMSIG(status) != SIGSEGV) {
        unlink(socket_path);
        unlink(core_path);
        return 15;
    }
    const auto verified = verify_core_file(core_path, address, !request, SIGSEGV, true);
    unlink(socket_path);
    unlink(core_path);
    return verified ? 100 + verified : 0;
}

int32_t procinfo_coredump() {
    rlimit core_limit{};
    core_limit.rlim_cur = RLIM_INFINITY;
    core_limit.rlim_max = RLIM_INFINITY;
    (void)setrlimit(RLIMIT_CORE, &core_limit);
    char original_pattern[256]{};
    size_t original_pattern_length = 0;
    if (!read_status_text(MINIOS_LAB_FS_CORE_PATTERN_PATH, original_pattern, sizeof(original_pattern),
                          original_pattern_length)) {
        return 1;
    }
    char original_uses_pid[32]{};
    size_t original_uses_pid_length = 0;
    if (!read_status_text(MINIOS_LAB_FS_CORE_USES_PID_PATH, original_uses_pid, sizeof(original_uses_pid),
                          original_uses_pid_length)) {
        return 2;
    }
    if (!directory_has_entry("/proc/sys/kernel", "core_pattern") ||
        !directory_has_entry("/proc/sys/kernel", "core_uses_pid")) {
        return 3;
    }
    if (!write_text_to_path(MINIOS_LAB_FS_CORE_PATTERN_PATH, MINIOS_LAB_FS_CORE_PATTERN_LINE) ||
        !write_text_to_path(MINIOS_LAB_FS_CORE_USES_PID_PATH, "0\n")) {
        return 4;
    }
    char pattern_readback[256]{};
    size_t pattern_readback_length = 0;
    if (!read_status_text(MINIOS_LAB_FS_CORE_PATTERN_PATH, pattern_readback, sizeof(pattern_readback),
                          pattern_readback_length) ||
        strcmp(pattern_readback, MINIOS_LAB_FS_CORE_PATTERN_LINE) != 0) {
        return 5;
    }
    char uses_pid_readback[32]{};
    size_t uses_pid_readback_length = 0;
    if (!read_status_text(MINIOS_LAB_FS_CORE_USES_PID_PATH, uses_pid_readback, sizeof(uses_pid_readback),
                          uses_pid_readback_length) ||
        strcmp(uses_pid_readback, "0\n") != 0) {
        return 6;
    }
    unlink(MINIOS_LAB_FS_CORE_NT_FILE_PATH);
    const auto mapping_file = open(MINIOS_LAB_FS_CORE_NT_FILE_PATH, O_CREAT | O_RDWR | O_TRUNC, 0600);
    if (mapping_file < 0) {
        return 30;
    }
    if (ftruncate(mapping_file, static_cast<off_t>(MINIOS_LAB_FS_CORE_NT_FILE_BYTES)) != 0) {
        close(mapping_file);
        unlink(MINIOS_LAB_FS_CORE_NT_FILE_PATH);
        return 31;
    }
    close(mapping_file);
    if (!write_core_file_pattern(MINIOS_LAB_FS_CORE_NT_FILE_PATH)) {
        unlink(MINIOS_LAB_FS_CORE_NT_FILE_PATH);
        return 32;
    }
    int32_t result = 0;
    for (int32_t scenario = 0; scenario < 4 && result == 0; ++scenario) {
        const auto filter_zero = scenario == MINIOS_LAB_FS_CORE_FILTER_ZERO ? 1 : 0;
        const auto not_dumpable = scenario == 2 ? MINIOS_LAB_FS_CORE_NOT_DUMPABLE : 0;
        const auto multithread = scenario == MINIOS_LAB_FS_CORE_MULTITHREAD_SCENARIO ? 1 : 0;
        int pipe_fds[2]{};
        if (pipe(pipe_fds) != 0) {
            result = 7;
            break;
        }
        const auto child = fork();
        if (child < 0) {
            close(pipe_fds[0]);
            close(pipe_fds[1]);
            result = 8;
            break;
        }
        if (!child) {
            close(pipe_fds[0]);
            procinfo_coredump_child(pipe_fds[1], filter_zero, not_dumpable, 0, multithread);
        }
        close(pipe_fds[1]);
        uint64_t address = 0;
        size_t got = 0;
        while (got < sizeof(address)) {
            const auto count = read(pipe_fds[0], reinterpret_cast<char*>(&address) + got, sizeof(address) - got);
            if (count <= 0) {
                break;
            }
            got += static_cast<size_t>(count);
        }
        close(pipe_fds[0]);
        int32_t status = 0;
        if (waitpid(child, &status, 0) != child) {
            result = 9;
            break;
        }
        if (got != sizeof(address)) {
            result = 10;
            break;
        }
        char core_path[128]{};
        if (!format_core_path(core_path, sizeof(core_path), static_cast<uint32_t>(child), 11)) {
            result = 11;
            break;
        }
        if (!WIFSIGNALED(status) || WTERMSIG(status) != SIGSEGV) {
            unlink(core_path);
            result = 12;
            break;
        }
        if (not_dumpable) {
            if (open(core_path, O_RDONLY) != -1) {
                unlink(core_path);
                result = 13;
                break;
            }
            if (errno != ENOENT) {
                unlink(core_path);
                result = 14;
                break;
            }
        } else {
            const auto verified = verify_core_file(core_path, address, filter_zero == 0, SIGSEGV, true);
            if (verified) {
                unlink(core_path);
                result = 100 + verified;
                break;
            }
            unlink(core_path);
        }
    }
    if (!result) {
        int ready_pipe[2]{};
        int go_pipe[2]{};
        if (pipe(ready_pipe) != 0 || pipe(go_pipe) != 0) {
            result = 33;
        } else {
            const auto file_child = fork();
            if (file_child < 0) {
                close(ready_pipe[0]);
                close(ready_pipe[1]);
                close(go_pipe[0]);
                close(go_pipe[1]);
                result = 34;
            } else if (!file_child) {
                close(ready_pipe[0]);
                close(go_pipe[1]);
                procinfo_coredump_file_mapping_child(ready_pipe[1], go_pipe[0]);
            } else {
                close(ready_pipe[1]);
                close(go_pipe[0]);
                uint64_t mapping_address = 0;
                size_t address_got = 0;
                while (address_got < sizeof(mapping_address)) {
                    const auto count = read(ready_pipe[0], reinterpret_cast<char*>(&mapping_address) + address_got,
                                            sizeof(mapping_address) - address_got);
                    if (count <= 0) {
                        break;
                    }
                    address_got += static_cast<size_t>(count);
                }
                close(ready_pipe[0]);
                const char go = 'g';
                if (write(go_pipe[1], &go, 1) != 1) {
                    result = 35;
                }
                close(go_pipe[1]);
                if (result == 0) {
                    if (address_got != sizeof(mapping_address)) {
                        result = 36;
                    } else {
                        int32_t file_status = 0;
                        if (waitpid(file_child, &file_status, 0) != file_child) {
                            result = 37;
                        } else if (!WIFSIGNALED(file_status) || WTERMSIG(file_status) != SIGSEGV) {
                            result = 38;
                        } else {
                            char core_path[128]{};
                            if (!format_core_path(core_path, sizeof(core_path), static_cast<uint32_t>(file_child),
                                                  11)) {
                                result = 39;
                            } else {
                                const auto verified = verify_core_file(core_path, 0, false, SIGSEGV, false);
                                if (verified) {
                                    result = 120 + verified;
                                } else if (!verify_core_file_mapping_data(core_path, mapping_address)) {
                                    result = 40;
                                }
                                unlink(core_path);
                            }
                        }
                    }
                }
            }
        }
    }
    if (result == 0) {
        if (!write_text_to_path(MINIOS_LAB_FS_CORE_PATTERN_PATH, MINIOS_LAB_FS_CORE_USES_PID_PATTERN_LINE) ||
            !write_text_to_path(MINIOS_LAB_FS_CORE_USES_PID_PATH, "1\n")) {
            result = 16;
        } else {
            int pipe_fds[2]{};
            if (pipe(pipe_fds) != 0) {
                result = 17;
            } else {
                const auto child = fork();
                if (child < 0) {
                    close(pipe_fds[0]);
                    close(pipe_fds[1]);
                    result = 18;
                } else {
                    if (!child) {
                        close(pipe_fds[0]);
                        procinfo_coredump_child(pipe_fds[1], 0, 0, 1, 0);
                    }
                    close(pipe_fds[1]);
                    uint64_t address = 0;
                    size_t got = 0;
                    while (got < sizeof(address)) {
                        const auto count =
                            read(pipe_fds[0], reinterpret_cast<char*>(&address) + got, sizeof(address) - got);
                        if (count <= 0) {
                            break;
                        }
                        got += static_cast<size_t>(count);
                    }
                    close(pipe_fds[0]);
                    int32_t status = 0;
                    if (waitpid(child, &status, 0) != child || got != sizeof(address)) {
                        result = 19;
                    } else if (!WIFSIGNALED(status) || WTERMSIG(status) != SIGABRT) {
                        result = 20;
                    } else {
                        char core_path[128]{};
                        if (!format_uses_pid_core_path(core_path, sizeof(core_path), static_cast<uint32_t>(child))) {
                            result = 21;
                        } else {
                            const auto verified = verify_core_file(core_path, address, true, SIGABRT, false);
                            if (verified) {
                                result = 120 + verified;
                            }
                            unlink(core_path);
                        }
                    }
                }
            }
        }
    }
    if (!result) {
        unlink(MINIOS_LAB_FS_CORE_PIPE_CORE_PATH);
        unlink(MINIOS_LAB_FS_CORE_PIPE_DONE_PATH);
        if (!write_text_to_path(MINIOS_LAB_FS_CORE_PATTERN_PATH, MINIOS_LAB_FS_CORE_PIPE_PATTERN_LINE)) {
            result = 22;
        } else {
            int pipe_fds[2]{};
            if (pipe(pipe_fds) != 0) {
                result = 23;
            } else {
                const auto child = fork();
                if (child < 0) {
                    close(pipe_fds[0]);
                    close(pipe_fds[1]);
                    result = 24;
                } else {
                    if (!child) {
                        close(pipe_fds[0]);
                        procinfo_coredump_child(pipe_fds[1], 0, 0, 0, 0);
                    }
                    close(pipe_fds[1]);
                    uint64_t address = 0;
                    size_t got = 0;
                    while (got < sizeof(address)) {
                        const auto count =
                            read(pipe_fds[0], reinterpret_cast<char*>(&address) + got, sizeof(address) - got);
                        if (count <= 0) {
                            break;
                        }
                        got += static_cast<size_t>(count);
                    }
                    close(pipe_fds[0]);
                    int32_t status = 0;
                    if (waitpid(child, &status, 0) != child || got != sizeof(address)) {
                        result = 25;
                    } else if (!WIFSIGNALED(status) || WTERMSIG(status) != SIGSEGV) {
                        result = 26;
                    } else {
                        char done_text[64]{};
                        size_t done_length = 0;
                        bool done = false;
                        for (int32_t attempt = 0; attempt < MINIOS_LAB_FS_CORE_PIPE_WAIT_ITERATIONS; ++attempt) {
                            if (read_status_text(MINIOS_LAB_FS_CORE_PIPE_DONE_PATH, done_text, sizeof(done_text),
                                                 done_length)) {
                                done = true;
                                break;
                            }
                            wait_monotonic_ns(MINIOS_LAB_FS_CORE_PIPE_POLL_NS);
                        }
                        if (!done) {
                            result = 27;
                        } else {
                            char pid_text[16]{};
                            char signal_text[16]{};
                            (void)format_decimal(pid_text, sizeof(pid_text), static_cast<uint32_t>(child));
                            (void)format_decimal(signal_text, sizeof(signal_text), SIGSEGV);
                            char expected[64]{};
                            size_t used = 0;
                            const auto pid_length = strlen(pid_text);
                            memcpy(expected, pid_text, pid_length);
                            used += pid_length;
                            expected[used++] = ' ';
                            const auto signal_length = strlen(signal_text);
                            memcpy(expected + used, signal_text, signal_length);
                            used += signal_length;
                            expected[used++] = '\n';
                            expected[used] = '\0';
                            if (strcmp(done_text, expected) != 0) {
                                result = 28;
                            } else {
                                const auto verified =
                                    verify_core_file(MINIOS_LAB_FS_CORE_PIPE_CORE_PATH, address, true, SIGSEGV, true);
                                if (verified) {
                                    result = 240 + verified;
                                }
                            }
                        }
                    }
                }
            }
        }
        unlink(MINIOS_LAB_FS_CORE_PIPE_CORE_PATH);
        unlink(MINIOS_LAB_FS_CORE_PIPE_DONE_PATH);
    }
    if (!result) {
        unlink(MINIOS_LAB_FS_CORE_DYN_CORE_PATH);
        unlink(MINIOS_LAB_FS_CORE_DYN_DONE_PATH);
        if (!write_text_to_path(MINIOS_LAB_FS_CORE_PATTERN_PATH, MINIOS_LAB_FS_CORE_DYN_PATTERN_LINE)) {
            result = 50;
        } else {
            int pipe_fds[2]{};
            if (pipe(pipe_fds) != 0) {
                result = 51;
            } else {
                const auto child = fork();
                if (child < 0) {
                    close(pipe_fds[0]);
                    close(pipe_fds[1]);
                    result = 52;
                } else {
                    if (!child) {
                        close(pipe_fds[0]);
                        procinfo_coredump_child(pipe_fds[1], 0, 0, 0, 0);
                    }
                    close(pipe_fds[1]);
                    uint64_t address = 0;
                    size_t got = 0;
                    while (got < sizeof(address)) {
                        const auto count =
                            read(pipe_fds[0], reinterpret_cast<char*>(&address) + got, sizeof(address) - got);
                        if (count <= 0) {
                            break;
                        }
                        got += static_cast<size_t>(count);
                    }
                    close(pipe_fds[0]);
                    int32_t status = 0;
                    if (waitpid(child, &status, 0) != child || got != sizeof(address)) {
                        result = 53;
                    } else if (!WIFSIGNALED(status) || WTERMSIG(status) != SIGSEGV) {
                        result = 54;
                    } else {
                        char done_text[64]{};
                        size_t done_length = 0;
                        bool done = false;
                        for (int32_t attempt = 0; attempt < MINIOS_LAB_FS_CORE_PIPE_WAIT_ITERATIONS; ++attempt) {
                            if (read_status_text(MINIOS_LAB_FS_CORE_DYN_DONE_PATH, done_text, sizeof(done_text),
                                                 done_length)) {
                                done = true;
                                break;
                            }
                            wait_monotonic_ns(MINIOS_LAB_FS_CORE_PIPE_POLL_NS);
                        }
                        if (!done) {
                            result = 55;
                        } else if (strcmp(done_text, MINIOS_LAB_FS_CORE_DYN_DONE_TEXT) != 0) {
                            result = 56;
                        } else {
                            const auto verified =
                                verify_core_file(MINIOS_LAB_FS_CORE_DYN_CORE_PATH, address, true, SIGSEGV, true);
                            if (verified) {
                                result = 240 + verified;
                            }
                        }
                    }
                }
            }
        }
        unlink(MINIOS_LAB_FS_CORE_DYN_CORE_PATH);
        unlink(MINIOS_LAB_FS_CORE_DYN_DONE_PATH);
    }
    if (!result && running_minios()) {
        if (!write_text_to_path_errno(MINIOS_LAB_FS_CORE_PATTERN_PATH, MINIOS_LAB_FS_CORE_SOCKET_INVALID_DOTDOT,
                                      EINVAL)) {
            result = 60;
        } else if (!write_text_to_path_errno(MINIOS_LAB_FS_CORE_PATTERN_PATH,
                                             MINIOS_LAB_FS_CORE_SOCKET_INVALID_RELATIVE, EINVAL)) {
            result = 61;
        } else if (!write_text_to_path_errno(MINIOS_LAB_FS_CORE_PATTERN_PATH, MINIOS_LAB_FS_CORE_SOCKET_INVALID_SPACE,
                                             EINVAL)) {
            result = 62;
        } else {
            const auto socket_result =
                run_core_socket_scenario(MINIOS_LAB_FS_CORE_SOCKET_PATH, MINIOS_LAB_FS_CORE_SOCKET_PATTERN,
                                         MINIOS_LAB_FS_CORE_SOCKET_CORE_PATH, false, false);
            if (socket_result) {
                result = 300 + socket_result;
            } else {
                const auto request_result =
                    run_core_socket_scenario(MINIOS_LAB_FS_CORE_SOCKET_REQ_PATH, MINIOS_LAB_FS_CORE_SOCKET_REQ_PATTERN,
                                             MINIOS_LAB_FS_CORE_SOCKET_REQ_CORE_PATH, true, false);
                if (request_result) {
                    result = 320 + request_result;
                } else {
                    const auto invalid_result =
                        run_core_socket_scenario(MINIOS_LAB_FS_CORE_SOCKET_REQ_PATH,
                                                 MINIOS_LAB_FS_CORE_SOCKET_REQ_PATTERN,
                                                 MINIOS_LAB_FS_CORE_SOCKET_REQ_CORE_PATH, true, true);
                    if (invalid_result) {
                        result = 340 + invalid_result;
                    }
                }
            }
        }
    }
    unlink(MINIOS_LAB_FS_CORE_NT_FILE_PATH);
    if (!write_text_to_path(MINIOS_LAB_FS_CORE_PATTERN_PATH, original_pattern) ||
        !write_text_to_path(MINIOS_LAB_FS_CORE_USES_PID_PATH, original_uses_pid)) {
        result = result ? result : 15;
    }
    return result;
}

int32_t corehelper(int32_t argc, char** argv) {
    if (argc < MINIOS_LAB_FS_CORE_PIPE_ARG_COUNT) {
        return 1;
    }
    const auto input_fd = open(argv[2], O_CREAT | O_WRONLY | O_TRUNC, 0600);
    if (input_fd < 0) {
        return 2;
    }
    char buffer[512]{};
    bool ok = true;
    for (;;) {
        const auto count = read(STDIN_FILENO, buffer, sizeof(buffer));
        if (count < 0) {
            ok = false;
            break;
        }
        if (!count) {
            break;
        }
        size_t written = 0;
        while (written < static_cast<size_t>(count)) {
            const auto sent = write(input_fd, buffer + written, static_cast<size_t>(count) - written);
            if (sent <= 0) {
                ok = false;
                break;
            }
            written += static_cast<size_t>(sent);
        }
        if (!ok) {
            break;
        }
    }
    close(input_fd);
    if (!ok) {
        return 3;
    }
    const auto done_fd = open(argv[3], O_CREAT | O_WRONLY | O_TRUNC, 0600);
    if (done_fd < 0) {
        return 4;
    }
    const auto wrote_pid = write_text(done_fd, argv[4]);
    const auto wrote_space = wrote_pid && write_text(done_fd, " ");
    const auto wrote_signal = wrote_space && write_text(done_fd, argv[5]);
    const auto wrote_newline = wrote_signal && write_text(done_fd, "\n");
    close(done_fd);
    return wrote_newline ? 0 : 5;
}

int32_t procinfo_coredump_filter() {
    char text[64]{};
    size_t length = 0;
    if (!read_status_text("/proc/self/coredump_filter", text, sizeof(text), length)) {
        return 1;
    }
    if (!valid_coredump_filter_text(text, length)) {
        return 2;
    }
    char initial[16]{};
    memcpy(initial, text, length);
    if (!write_text_to_path("/proc/self/coredump_filter", "0x7f\n")) {
        return 3;
    }
    if (!read_status_text("/proc/self/coredump_filter", text, sizeof(text), length) ||
        strcmp(text, "0000007f\n") != 0) {
        return 4;
    }
    if (!write_text_to_path("/proc/self/coredump_filter", "077\n")) {
        return 5;
    }
    if (!read_status_text("/proc/self/coredump_filter", text, sizeof(text), length) ||
        strcmp(text, "0000003f\n") != 0) {
        return 6;
    }
    if (!write_text_to_path("/proc/self/coredump_filter", "33\n")) {
        return 7;
    }
    if (!read_status_text("/proc/self/coredump_filter", text, sizeof(text), length) ||
        strcmp(text, "00000021\n") != 0) {
        return 8;
    }
    if (!write_text_to_path("/proc/self/coredump_filter", "0x1ff\n")) {
        return 9;
    }
    if (!read_status_text("/proc/self/coredump_filter", text, sizeof(text), length) ||
        strcmp(text, "000001ff\n") != 0) {
        return 10;
    }
    if (!write_text_to_path("/proc/self/coredump_filter", "0xffffffff\n")) {
        return 11;
    }
    if (!read_status_text("/proc/self/coredump_filter", text, sizeof(text), length) ||
        strcmp(text, "000001ff\n") != 0) {
        return 12;
    }
    if (!write_text_to_path_errno("/proc/self/coredump_filter", "0x100000000\n", ERANGE)) {
        return 13;
    }
    if (!write_text_to_path_errno("/proc/self/coredump_filter", "7f\n", EINVAL)) {
        return 14;
    }
    if (!write_text_to_path_errno("/proc/self/coredump_filter", "abc\n", EINVAL)) {
        return 15;
    }
    if (!write_text_to_path("/proc/self/coredump_filter", "0\n")) {
        return 16;
    }
    if (!read_status_text("/proc/self/coredump_filter", text, sizeof(text), length) ||
        strcmp(text, "00000000\n") != 0) {
        return 17;
    }
    if (!write_text_to_path("/proc/self/coredump_filter", "0x55\n")) {
        return 18;
    }
    const auto child = fork();
    if (child < 0) {
        return 19;
    }
    if (!child) {
        char inherited[64]{};
        size_t inherited_length = 0;
        if (!read_status_text("/proc/self/coredump_filter", inherited, sizeof(inherited), inherited_length)) {
            _exit(20);
        }
        _exit(strcmp(inherited, "00000055\n") == 0 ? 0 : 21);
    }
    int32_t status = 0;
    if (waitpid(child, &status, 0) != child) {
        return 22;
    }
    if (!WIFEXITED(status) || WEXITSTATUS(status) != 0) {
        return 23;
    }
    if (!write_text_to_path("/proc/self/coredump_filter", initial)) {
        return 24;
    }
    return 0;
}

int32_t procinfo_auxv() {
    constexpr size_t MINIOS_LAB_FS_PROC_AUXV_WORDS = 66;
    constexpr uint64_t MINIOS_LAB_FS_PROC_AT_NULL = 0;
    constexpr uint64_t MINIOS_LAB_FS_PROC_AT_PHDR = 3;
    constexpr uint64_t MINIOS_LAB_FS_PROC_AT_PHENT = 4;
    constexpr uint64_t MINIOS_LAB_FS_PROC_AT_PHNUM = 5;
    constexpr uint64_t MINIOS_LAB_FS_PROC_AT_PAGESZ = 6;
    constexpr uint64_t MINIOS_LAB_FS_PROC_AT_ENTRY = 9;
    constexpr uint64_t MINIOS_LAB_FS_PROC_AT_UID = 11;
    constexpr uint64_t MINIOS_LAB_FS_PROC_AT_EUID = 12;
    constexpr uint64_t MINIOS_LAB_FS_PROC_AT_GID = 13;
    constexpr uint64_t MINIOS_LAB_FS_PROC_AT_EGID = 14;
    constexpr uint64_t MINIOS_LAB_FS_PROC_AT_EXECFN = 31;
    uint64_t auxv[MINIOS_LAB_FS_PROC_AUXV_WORDS]{};
    const auto size = prctl(MINIOS_LAB_FS_PROC_GET_AUXV_REQUEST, auxv, sizeof(auxv), 0, 0);
    if (size != static_cast<int32_t>(sizeof(auxv))) {
        return 1;
    }
    bool seen_phdr = false;
    bool seen_phent = false;
    bool seen_phnum = false;
    bool seen_pagesz = false;
    bool seen_entry = false;
    bool seen_uid = false;
    bool seen_euid = false;
    bool seen_gid = false;
    bool seen_egid = false;
    bool seen_execfn = false;
    bool seen_null = false;
    for (size_t i = 0; i + 1 < MINIOS_LAB_FS_PROC_AUXV_WORDS; i += 2) {
        const auto key = auxv[i];
        const auto value = auxv[i + 1];
        if (key == MINIOS_LAB_FS_PROC_AT_NULL) {
            seen_null = true;
            break;
        }
        if (key == MINIOS_LAB_FS_PROC_AT_PHDR) {
            seen_phdr = value != 0;
        } else if (key == MINIOS_LAB_FS_PROC_AT_PHENT) {
            seen_phent = value != 0;
        } else if (key == MINIOS_LAB_FS_PROC_AT_PHNUM) {
            seen_phnum = value != 0;
        } else if (key == MINIOS_LAB_FS_PROC_AT_PAGESZ) {
            seen_pagesz = value == 4096;
        } else if (key == MINIOS_LAB_FS_PROC_AT_ENTRY) {
            seen_entry = value != 0;
        } else if (key == MINIOS_LAB_FS_PROC_AT_UID) {
            seen_uid = value == 0;
        } else if (key == MINIOS_LAB_FS_PROC_AT_EUID) {
            seen_euid = value == 0;
        } else if (key == MINIOS_LAB_FS_PROC_AT_GID) {
            seen_gid = value == 0;
        } else if (key == MINIOS_LAB_FS_PROC_AT_EGID) {
            seen_egid = value == 0;
        } else if (key == MINIOS_LAB_FS_PROC_AT_EXECFN) {
            seen_execfn = value != 0;
        }
    }
    const auto complete = seen_phdr && seen_phent && seen_phnum && seen_pagesz && seen_entry && seen_uid && seen_euid &&
                          seen_gid && seen_egid && seen_execfn && seen_null;
    if (!complete) {
        return 2;
    }
    uint64_t small[2]{};
    if (prctl(MINIOS_LAB_FS_PROC_GET_AUXV_REQUEST, small, sizeof(small), 0, 0) != static_cast<int32_t>(sizeof(auxv))) {
        return 3;
    }
    if (small[0] != auxv[0] || small[1] != auxv[1]) {
        return 4;
    }
    if (prctl(MINIOS_LAB_FS_PROC_GET_AUXV_REQUEST, nullptr, 0, 0, 0) != static_cast<int32_t>(sizeof(auxv))) {
        return 5;
    }
    if (prctl(MINIOS_LAB_FS_PROC_GET_AUXV_REQUEST, auxv, 0, 0, 0) != static_cast<int32_t>(sizeof(auxv))) {
        return 6;
    }
    if (prctl(MINIOS_LAB_FS_PROC_GET_AUXV_REQUEST, nullptr, 8, 0, 0) != -1 || errno != EFAULT) {
        return 7;
    }
    return 0;
}

int32_t procinfo_memory_views() {
    char text[256]{};
    size_t length = 0;
    if (!read_status_text("/proc/self/statm", text, sizeof(text), length)) {
        return 1;
    }
    uint64_t fields[7]{};
    if (!parse_decimal_fields(text, fields, 7)) {
        return 2;
    }
    if (!fields[0] || !fields[1]) {
        return 3;
    }
    if (fields[0] < fields[1]) {
        return 3;
    }
    constexpr size_t MINIOS_LAB_FS_PROC_GROW_BYTES = 8192;
    constexpr size_t MINIOS_LAB_FS_PROC_GROW_STRIDE = 4096;
    const auto mapped =
        mmap(nullptr, MINIOS_LAB_FS_PROC_GROW_BYTES, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (mapped == MAP_FAILED) {
        return 4;
    }
    auto* const bytes = static_cast<volatile uint8_t*>(mapped);
    bytes[0] = 1;
    bytes[MINIOS_LAB_FS_PROC_GROW_STRIDE] = 2;
    if (!read_status_text("/proc/self/statm", text, sizeof(text), length)) {
        munmap(mapped, MINIOS_LAB_FS_PROC_GROW_BYTES);
        return 5;
    }
    uint64_t grown[7]{};
    if (!parse_decimal_fields(text, grown, 7)) {
        munmap(mapped, MINIOS_LAB_FS_PROC_GROW_BYTES);
        return 6;
    }
    munmap(mapped, MINIOS_LAB_FS_PROC_GROW_BYTES);
    if (grown[0] < fields[0] + 2) {
        return 7;
    }
    if (grown[1] < fields[1] + 2) {
        return 7;
    }
    if (!read_status_text("/proc/self/oom_score", text, sizeof(text), length)) {
        return 8;
    }
    uint64_t score[1]{};
    if (!parse_decimal_fields(text, score, 1) || score[0] > 2000) {
        return 9;
    }
    const auto base_score = score[0];
    if (!write_text_to_path("/proc/self/oom_score_adj", "-1000\n")) {
        return 10;
    }
    if (!read_status_text("/proc/self/oom_score", text, sizeof(text), length)) {
        return 11;
    }
    if (!parse_decimal_fields(text, score, 1) || score[0] != 0) {
        return 12;
    }
    if (!write_text_to_path("/proc/self/oom_score_adj", "1000\n")) {
        return 13;
    }
    if (!read_status_text("/proc/self/oom_score", text, sizeof(text), length)) {
        return 14;
    }
    if (!parse_decimal_fields(text, score, 1) || score[0] <= base_score) {
        return 15;
    }
    if (!write_text_to_path("/proc/self/oom_score_adj", "0\n")) {
        return 16;
    }
    return 0;
}

int32_t procinfo_timer_controls() {
    if (prctl(PR_GET_TIMERSLACK, 0, 0, 0, 0) != 50000) {
        return 1;
    }
    if (prctl(PR_SET_TIMERSLACK, 12345, 0, 0, 0) != 0) {
        return 2;
    }
    if (prctl(PR_GET_TIMERSLACK, 0, 0, 0, 0) != 12345) {
        return 3;
    }
    char text[64]{};
    size_t length = 0;
    if (!read_status_text("/proc/self/timerslack_ns", text, sizeof(text), length)) {
        return 4;
    }
    if (strcmp(text, "12345\n") != 0) {
        return 5;
    }
    if (!write_text_to_path("/proc/self/timerslack_ns", "777\n")) {
        return 6;
    }
    if (prctl(PR_GET_TIMERSLACK, 0, 0, 0, 0) != 777) {
        return 7;
    }
    if (!write_text_to_path_errno("/proc/self/timerslack_ns", "abc\n", EINVAL)) {
        return 8;
    }
    if (!write_text_to_path_errno("/proc/self/timerslack_ns", "-1\n", EINVAL)) {
        return 9;
    }
    if (!write_text_to_path("/proc/self/timerslack_ns", "0\n")) {
        return 10;
    }
    if (prctl(PR_GET_TIMERSLACK, 0, 0, 0, 0) != 50000) {
        return 11;
    }
    if (prctl(PR_SET_TIMERSLACK, 12345, 0, 0, 0) != 0) {
        return 12;
    }
    const auto child = fork();
    if (child < 0) {
        return 13;
    }
    if (!child) {
        _exit(prctl(PR_GET_TIMERSLACK, 0, 0, 0, 0) == 12345 ? 0 : 14);
    }
    int32_t status = 0;
    if (waitpid(child, &status, 0) != child) {
        return 15;
    }
    if (!WIFEXITED(status) || WEXITSTATUS(status) != 0) {
        return 15;
    }
    if (prctl(PR_SET_TIMERSLACK, 0, 0, 0, 0) != 0) {
        return 16;
    }
    if (prctl(PR_GET_TIMERSLACK, 0, 0, 0, 0) != 50000) {
        return 17;
    }
    return 0;
}

int32_t procinfo_dumpable() {
    if (prctl(PR_GET_DUMPABLE, 0, 0, 0, 0) != 1) {
        return 1;
    }
    if (prctl(PR_SET_DUMPABLE, 2, 0, 0, 0) != -1 || errno != EINVAL) {
        return 2;
    }
    if (prctl(PR_SET_DUMPABLE, 0, 0, 0, 0) != 0) {
        return 3;
    }
    if (prctl(PR_GET_DUMPABLE, 0, 0, 0, 0) != 0) {
        return 4;
    }
    const auto child = fork();
    if (child < 0) {
        return 5;
    }
    if (!child) {
        _exit(prctl(PR_GET_DUMPABLE, 0, 0, 0, 0) == 0 ? 0 : 6);
    }
    int32_t status = 0;
    if (waitpid(child, &status, 0) != child) {
        return 7;
    }
    if (!WIFEXITED(status) || WEXITSTATUS(status) != 0) {
        return 8;
    }
    if (prctl(PR_SET_DUMPABLE, 1, 0, 0, 0) != 0) {
        return 9;
    }
    if (prctl(PR_GET_DUMPABLE, 0, 0, 0, 0) != 1) {
        return 10;
    }
    return 0;
}

int32_t procinfo_wchan() {
    char self_wchan[64]{};
    size_t self_length = 0;
    if (!read_status_text("/proc/self/wchan", self_wchan, sizeof(self_wchan), self_length)) {
        return 1;
    }
    if (strcmp(self_wchan, "0") != 0) {
        return 2;
    }
    int ready[2]{};
    int block[2]{};
    if (pipe(ready) != 0) {
        return 3;
    }
    if (pipe(block) != 0) {
        close(ready[0]);
        close(ready[1]);
        return 3;
    }
    const auto child = fork();
    if (child < 0) {
        close(ready[0]);
        close(ready[1]);
        close(block[0]);
        close(block[1]);
        return 4;
    }
    if (!child) {
        close(ready[0]);
        close(block[1]);
        const char ready_byte = 'r';
        if (write(ready[1], &ready_byte, 1) != 1) {
            _exit(1);
        }
        char input = 0;
        (void)read(block[0], &input, 1);
        _exit(0);
    }
    close(ready[1]);
    close(block[0]);
    char ready_byte = 0;
    if (read(ready[0], &ready_byte, 1) != 1) {
        close(ready[0]);
        close(block[1]);
        return 5;
    }
    char wchan_path[64]{};
    if (!format_pid_subpath(wchan_path, sizeof(wchan_path), static_cast<uint32_t>(child), "/wchan")) {
        close(ready[0]);
        close(block[1]);
        return 6;
    }
    bool observed = false;
    char wchan[128]{};
    size_t wchan_length = 0;
    for (int32_t attempt = 0; attempt < 200; ++attempt) {
        if (read_status_text(wchan_path, wchan, sizeof(wchan), wchan_length)) {
            if (strcmp(wchan, "0") != 0) {
                observed = true;
                break;
            }
        }
        wait_monotonic_ns(1000000);
    }
    const char wake_byte = 'w';
    const auto wrote = write(block[1], &wake_byte, 1);
    close(block[1]);
    close(ready[0]);
    int32_t status = 0;
    const auto waited = waitpid(child, &status, 0);
    if (wrote != 1 || waited != child) {
        return 7;
    }
    if (!WIFEXITED(status) || WEXITSTATUS(status) != 0) {
        return 8;
    }
    if (!observed) {
        return 9;
    }
    const auto length = strlen(wchan);
    if (length < 1) {
        return 10;
    }
    if (wchan[length - 1] == '\n') {
        return 11;
    }
    return 0;
}

bool parse_u64_token(const char* token, size_t length, uint64_t& value) {
    if (!length) {
        return false;
    }
    value = 0;
    for (size_t i = 0; i < length; ++i) {
        if (token[i] < '0' || token[i] > '9') {
            return false;
        }
        value = value * 10 + static_cast<uint64_t>(token[i] - '0');
    }
    return true;
}

bool is_lock_space(char value) {
    return value == ' ' || value == '\t';
}

bool lock_token_equals(const char* token, size_t length, const char* expected) {
    const auto expected_length = strlen(expected);
    return length == expected_length && memcmp(token, expected, length) == 0;
}

bool locks_text_has(const char* text, uint64_t expected_pid, uint64_t expected_ino, uint64_t expected_start,
                    bool expect_infinite, uint64_t expected_end) {
    for (const char* line = text; line && *line;) {
        const char* end = strchr(line, '\n');
        const char* line_end = end ? end : line + strlen(line);
        const char* tokens[8]{};
        size_t lengths[8]{};
        size_t count = 0;
        const char* cursor = line;
        while (cursor < line_end && count < 8) {
            while (cursor < line_end && is_lock_space(*cursor)) {
                ++cursor;
            }
            if (cursor >= line_end) {
                break;
            }
            const auto* start = cursor;
            while (cursor < line_end && !is_lock_space(*cursor)) {
                ++cursor;
            }
            tokens[count] = start;
            lengths[count] = static_cast<size_t>(cursor - start);
            ++count;
        }
        if (count == 8) {
            const auto header_matches = lock_token_equals(tokens[1], lengths[1], "POSIX") &&
                                        lock_token_equals(tokens[2], lengths[2], "ADVISORY") &&
                                        lock_token_equals(tokens[3], lengths[3], "WRITE");
            if (header_matches) {
                uint64_t pid = 0;
                uint64_t inode = 0;
                uint64_t start = 0;
                uint64_t finish = 0;
                bool ok = parse_u64_token(tokens[4], lengths[4], pid) && pid == expected_pid;
                if (ok) {
                    const char* colon = nullptr;
                    for (size_t i = 0; i < lengths[5]; ++i) {
                        if (tokens[5][i] == ':') {
                            colon = tokens[5] + i;
                        }
                    }
                    ok = colon != nullptr &&
                         parse_u64_token(colon + 1, static_cast<size_t>(tokens[5] + lengths[5] - colon - 1), inode) &&
                         inode == expected_ino;
                }
                ok = ok && parse_u64_token(tokens[6], lengths[6], start) && start == expected_start;
                if (ok && expect_infinite) {
                    ok = lengths[7] == 3 && memcmp(tokens[7], "EOF", 3) == 0;
                } else if (ok) {
                    ok = parse_u64_token(tokens[7], lengths[7], finish) && finish == expected_end;
                }
                if (ok) {
                    return true;
                }
            }
        }
        line = end ? end + 1 : nullptr;
    }
    return false;
}

struct LabProcTaskContext {
    int32_t release_fd;
    volatile int32_t tid;
};

void* lab_proc_task_worker(void* raw) {
    auto* const context = static_cast<LabProcTaskContext*>(raw);
    context->tid = static_cast<int32_t>(syscall(SYS_gettid));
    char byte = 0;
    ssize_t result = 0;
    do {
        result = read(context->release_fd, &byte, 1);
    } while (result < 0 && errno == EINTR);
    return nullptr;
}

int32_t procinfo_task_directory_checks() {
    if (!directory_has_entry("/proc/self", "task")) {
        return 1;
    }
    int32_t ready[2]{};
    int32_t release[2]{};
    if (pipe(ready) != 0 || pipe(release) != 0) {
        return 2;
    }
    LabProcTaskContext context{release[0], 0};
    pthread_t worker{};
    if (pthread_create(&worker, nullptr, lab_proc_task_worker, &context) != 0) {
        close(ready[0]);
        close(ready[1]);
        close(release[0]);
        close(release[1]);
        return 3;
    }
    constexpr uint32_t MINIOS_LAB_FS_PROC_TASK_WAIT_LIMIT = 1000000U;
    for (uint32_t attempt = 0; attempt < MINIOS_LAB_FS_PROC_TASK_WAIT_LIMIT && context.tid == 0; ++attempt) {
        sched_yield();
    }
    const auto tid = static_cast<uint32_t>(context.tid);
    if (!tid) {
        close(release[1]);
        (void)pthread_join(worker, nullptr);
        close(ready[0]);
        close(ready[1]);
        close(release[0]);
        return 4;
    }
    const auto pid = static_cast<uint32_t>(getpid());
    char pid_name[16]{};
    char tid_name[16]{};
    if (!format_decimal(pid_name, sizeof(pid_name), pid) || !format_decimal(tid_name, sizeof(tid_name), tid)) {
        close(release[1]);
        (void)pthread_join(worker, nullptr);
        close(ready[0]);
        close(ready[1]);
        close(release[0]);
        return 5;
    }
    if (!directory_has_entry("/proc/self/task", pid_name) || !directory_has_entry("/proc/self/task", tid_name)) {
        close(release[1]);
        (void)pthread_join(worker, nullptr);
        close(ready[0]);
        close(ready[1]);
        close(release[0]);
        return 6;
    }
    char status_path[128]{};
    char status_text[512]{};
    size_t status_length = 0;
    if (!format_pid_task_subpath(status_path, sizeof(status_path), pid, tid, "/status")) {
        close(release[1]);
        (void)pthread_join(worker, nullptr);
        close(ready[0]);
        close(ready[1]);
        close(release[0]);
        return 7;
    }
    if (!read_status_text(status_path, status_text, sizeof(status_text), status_length)) {
        close(release[1]);
        (void)pthread_join(worker, nullptr);
        close(ready[0]);
        close(ready[1]);
        close(release[0]);
        return 8;
    }
    char pid_value[32]{};
    char tgid_value[32]{};
    uint64_t parsed_pid[1]{};
    uint64_t parsed_tgid[1]{};
    if (!status_line(status_text, "Pid:", pid_value, sizeof(pid_value)) ||
        !status_line(status_text, "Tgid:", tgid_value, sizeof(tgid_value))) {
        close(release[1]);
        (void)pthread_join(worker, nullptr);
        close(ready[0]);
        close(ready[1]);
        close(release[0]);
        return 9;
    }
    if (!parse_leading_numbers(pid_value, parsed_pid, 1) || !parse_leading_numbers(tgid_value, parsed_tgid, 1)) {
        close(release[1]);
        (void)pthread_join(worker, nullptr);
        close(ready[0]);
        close(ready[1]);
        close(release[0]);
        return 10;
    }
    if (parsed_pid[0] != tid || parsed_tgid[0] != pid) {
        close(release[1]);
        (void)pthread_join(worker, nullptr);
        close(ready[0]);
        close(ready[1]);
        close(release[0]);
        return 11;
    }
    if (!format_pid_task_subpath(status_path, sizeof(status_path), pid, pid, "/status")) {
        close(release[1]);
        (void)pthread_join(worker, nullptr);
        close(ready[0]);
        close(ready[1]);
        close(release[0]);
        return 12;
    }
    if (!read_status_text(status_path, status_text, sizeof(status_text), status_length)) {
        close(release[1]);
        (void)pthread_join(worker, nullptr);
        close(ready[0]);
        close(ready[1]);
        close(release[0]);
        return 13;
    }
    if (!status_line(status_text, "Pid:", pid_value, sizeof(pid_value)) ||
        !status_line(status_text, "Tgid:", tgid_value, sizeof(tgid_value))) {
        close(release[1]);
        (void)pthread_join(worker, nullptr);
        close(ready[0]);
        close(ready[1]);
        close(release[0]);
        return 14;
    }
    if (!parse_leading_numbers(pid_value, parsed_pid, 1) || !parse_leading_numbers(tgid_value, parsed_tgid, 1)) {
        close(release[1]);
        (void)pthread_join(worker, nullptr);
        close(ready[0]);
        close(ready[1]);
        close(release[0]);
        return 15;
    }
    if (parsed_pid[0] != pid || parsed_tgid[0] != pid) {
        close(release[1]);
        (void)pthread_join(worker, nullptr);
        close(ready[0]);
        close(ready[1]);
        close(release[0]);
        return 16;
    }
    if (!format_pid_task_subpath(status_path, sizeof(status_path), pid, 4294967295U, "/status")) {
        close(release[1]);
        (void)pthread_join(worker, nullptr);
        close(ready[0]);
        close(ready[1]);
        close(release[0]);
        return 17;
    }
    errno = 0;
    if (open(status_path, O_RDONLY) != -1 || errno != ENOENT) {
        close(release[1]);
        (void)pthread_join(worker, nullptr);
        close(ready[0]);
        close(ready[1]);
        close(release[0]);
        return 18;
    }
    const char release_byte = 1;
    (void)write(release[1], &release_byte, 1);
    close(release[1]);
    (void)pthread_join(worker, nullptr);
    close(ready[0]);
    close(ready[1]);
    close(release[0]);
    if (!format_pid_task_subpath(status_path, sizeof(status_path), pid, tid, "/status")) {
        return 19;
    }
    bool removed = false;
    for (uint32_t attempt = 0; attempt < MINIOS_LAB_FS_PROC_TASK_WAIT_LIMIT; ++attempt) {
        const auto fd = open(status_path, O_RDONLY);
        if (fd < 0) {
            if (errno == ENOENT) {
                removed = true;
                break;
            }
            return 20;
        }
        close(fd);
        sched_yield();
    }
    if (!removed) {
        return 21;
    }
    return 0;
}

int32_t procinfo_extra_views() {
    if (!directory_has_entry("/proc/self", "auxv")) {
        return 1;
    }
    if (!directory_has_entry("/proc/self", "cwd")) {
        return 2;
    }
    if (!directory_has_entry("/proc/self", "root")) {
        return 3;
    }
    if (!directory_has_entry("/proc/self", "exe")) {
        return 4;
    }
    if (!directory_has_entry("/proc", "uptime")) {
        return 5;
    }
    if (!directory_has_entry("/proc", "version")) {
        return 6;
    }
    if (!directory_has_entry("/proc", "filesystems")) {
        return 7;
    }
    if (!directory_has_entry("/proc/sys/kernel", "hostname")) {
        return 8;
    }
    if (!directory_has_entry("/proc/sys/kernel", "domainname")) {
        return 9;
    }
    char cwd[128]{};
    if (!getcwd(cwd, sizeof(cwd))) {
        return 10;
    }
    char link[256]{};
    const auto cwd_length = readlink("/proc/self/cwd", link, sizeof(link) - 1);
    if (cwd_length != static_cast<ssize_t>(strlen(cwd))) {
        return 11;
    }
    if (memcmp(link, cwd, static_cast<size_t>(cwd_length)) != 0) {
        return 12;
    }
    link[cwd_length] = '\0';
    const auto root_length = readlink("/proc/self/root", link, sizeof(link) - 1);
    if (root_length != 1 || link[0] != '/') {
        return 13;
    }
    const auto exe_length = readlink("/proc/self/exe", link, sizeof(link) - 1);
    if (exe_length <= 0) {
        return 14;
    }
    link[exe_length] = '\0';
    if (strcmp(link, "/musl") != 0) {
        return 15;
    }
    char auxv[1024]{};
    size_t auxv_length = 0;
    if (!read_status_text("/proc/self/auxv", auxv, sizeof(auxv), auxv_length)) {
        return 16;
    }
    if (auxv_length % 16 != 0) {
        return 17;
    }
    bool pagesz_found = false;
    bool null_found = false;
    for (size_t i = 0; i + 16 <= auxv_length; i += 16) {
        uint64_t key = 0;
        uint64_t value = 0;
        memcpy(&key, auxv + i, sizeof(key));
        memcpy(&value, auxv + i + 8, sizeof(value));
        if (key == 6 && value == 4096) {
            pagesz_found = true;
        }
        if (key == 0) {
            null_found = true;
            break;
        }
    }
    if (!pagesz_found || !null_found) {
        return 18;
    }
    char text[256]{};
    size_t text_length = 0;
    if (!read_status_text("/proc/uptime", text, sizeof(text), text_length)) {
        return 19;
    }
    if (strchr(text, '.') == nullptr || strchr(text, ' ') == nullptr) {
        return 20;
    }
    memset(text, 0, sizeof(text));
    if (!read_status_text("/proc/version", text, sizeof(text), text_length)) {
        return 21;
    }
    if (strncmp(text, "Linux version ", 14) != 0) {
        return 22;
    }
    memset(text, 0, sizeof(text));
    if (!read_status_text("/proc/filesystems", text, sizeof(text), text_length)) {
        return 23;
    }
    if (strstr(text, "tmpfs") == nullptr) {
        return 24;
    }
    if (!directory_has_entry("/proc/self", "mountinfo") || !directory_has_entry("/proc/self", "mounts")) {
        return 32;
    }
    char mountinfo[4096]{};
    size_t mountinfo_length = 0;
    if (!read_status_text("/proc/self/mountinfo", mountinfo, sizeof(mountinfo), mountinfo_length)) {
        return 33;
    }
    if (strstr(mountinfo, " - ") == nullptr || strstr(mountinfo, " / ") == nullptr) {
        return 34;
    }
    char pid_mountinfo_path[64]{};
    if (!format_pid_subpath(pid_mountinfo_path, sizeof(pid_mountinfo_path), static_cast<uint32_t>(getpid()),
                            "/mountinfo")) {
        return 35;
    }
    char pid_mountinfo[4096]{};
    size_t pid_mountinfo_length = 0;
    if (!read_status_text(pid_mountinfo_path, pid_mountinfo, sizeof(pid_mountinfo), pid_mountinfo_length) ||
        strcmp(pid_mountinfo, mountinfo) != 0) {
        return 36;
    }
    char mounts_text[4096]{};
    size_t mounts_text_length = 0;
    char global_mounts[4096]{};
    size_t global_mounts_length = 0;
    if (!read_status_text("/proc/self/mounts", mounts_text, sizeof(mounts_text), mounts_text_length) ||
        !read_status_text("/proc/mounts", global_mounts, sizeof(global_mounts), global_mounts_length)) {
        return 37;
    }
    if (strcmp(mounts_text, global_mounts) != 0 || strchr(mounts_text, '/') == nullptr) {
        return 37;
    }
    if (!directory_has_entry("/proc", "locks")) {
        return 25;
    }
    constexpr char MINIOS_LAB_FS_PROC_LOCK_PATH[] = "/tmp/abi/proc-locks-file";
    unlink(MINIOS_LAB_FS_PROC_LOCK_PATH);
    const auto lock_fd = open(MINIOS_LAB_FS_PROC_LOCK_PATH, O_CREAT | O_RDWR | O_TRUNC, 0600);
    if (lock_fd < 0) {
        return 26;
    }
    struct stat lock_stat{};
    if (fstat(lock_fd, &lock_stat) != 0) {
        close(lock_fd);
        return 27;
    }
    struct flock lock{};
    lock.l_type = F_WRLCK;
    lock.l_whence = SEEK_SET;
    lock.l_start = 100;
    lock.l_len = 200;
    if (fcntl(lock_fd, F_SETLK, &lock) != 0) {
        close(lock_fd);
        return 28;
    }
    char locks_text[4096]{};
    size_t locks_length = 0;
    if (!read_file_text("/proc/locks", locks_text, sizeof(locks_text), locks_length) ||
        !locks_text_has(locks_text, static_cast<uint64_t>(getpid()), lock_stat.st_ino, 100, false, 299)) {
        close(lock_fd);
        return 29;
    }
    lock.l_type = F_UNLCK;
    if (fcntl(lock_fd, F_SETLK, &lock) != 0) {
        close(lock_fd);
        return 30;
    }
    memset(locks_text, 0, sizeof(locks_text));
    if (!read_file_text("/proc/locks", locks_text, sizeof(locks_text), locks_length) ||
        locks_text_has(locks_text, static_cast<uint64_t>(getpid()), lock_stat.st_ino, 100, false, 299)) {
        close(lock_fd);
        return 31;
    }
    close(lock_fd);
    unlink(MINIOS_LAB_FS_PROC_LOCK_PATH);
    const auto task_directory_result = procinfo_task_directory_checks();
    if (task_directory_result) {
        return 100 + task_directory_result;
    }
    return 0;
}

LabSockFprog make_sock_fprog(LabSockFilter* filter, size_t length) {
    LabSockFprog program{};
    program.len = static_cast<uint16_t>(length);
    program.filter = filter;
    return program;
}

int32_t procinfo_seccomp_filter_child() {
    if (prctl(PR_GET_SECCOMP, 0, 0, 0, 0) != 0) {
        return 1;
    }
    if (prctl(PR_SET_SECCOMP, 3, 0, 0, 0) != -1 || errno != EINVAL) {
        return 2;
    }
    if (prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0) {
        return 3;
    }
    uint32_t action = MINIOS_LAB_FS_SECCOMP_RET_ALLOW;
    if (syscall(MINIOS_LAB_FS_SECCOMP_SYSCALL_NUMBER, MINIOS_LAB_FS_SECCOMP_OP_GET_ACTION_AVAIL, 0,
                reinterpret_cast<unsigned long>(&action)) != 0) {
        return 4;
    }
    action = MINIOS_LAB_FS_SECCOMP_RET_INVALID;
    if (syscall(MINIOS_LAB_FS_SECCOMP_SYSCALL_NUMBER, MINIOS_LAB_FS_SECCOMP_OP_GET_ACTION_AVAIL, 0,
                reinterpret_cast<unsigned long>(&action)) != -1 ||
        errno != EOPNOTSUPP) {
        return 5;
    }
    if (syscall(MINIOS_LAB_FS_SECCOMP_SYSCALL_NUMBER, MINIOS_LAB_FS_SECCOMP_OP_GET_ACTION_AVAIL, 1,
                reinterpret_cast<unsigned long>(&action)) != -1 ||
        errno != EINVAL) {
        return 6;
    }
    if (syscall(MINIOS_LAB_FS_SECCOMP_SYSCALL_NUMBER, MINIOS_LAB_FS_SECCOMP_OP_GET_ACTION_AVAIL, 0, 0) != -1 ||
        errno != EFAULT) {
        return 7;
    }
    LabSeccompNotifSizes sizes{};
    if (syscall(MINIOS_LAB_FS_SECCOMP_SYSCALL_NUMBER, MINIOS_LAB_FS_SECCOMP_OP_GET_NOTIF_SIZES, 0,
                reinterpret_cast<unsigned long>(&sizes)) != 0) {
        return 8;
    }
    if (sizes.seccomp_notif != MINIOS_LAB_FS_SECCOMP_NOTIF_BYTES) {
        return 9;
    }
    if (sizes.seccomp_notif_resp != MINIOS_LAB_FS_SECCOMP_NOTIF_RESP_BYTES) {
        return 9;
    }
    if (sizes.seccomp_data != MINIOS_LAB_FS_SECCOMP_DATA_BYTES) {
        return 9;
    }
    if (syscall(MINIOS_LAB_FS_SECCOMP_SYSCALL_NUMBER, MINIOS_LAB_FS_SECCOMP_OP_GET_NOTIF_SIZES, 1,
                reinterpret_cast<unsigned long>(&sizes)) != -1 ||
        errno != EINVAL) {
        return 10;
    }
    if (syscall(MINIOS_LAB_FS_SECCOMP_SYSCALL_NUMBER, MINIOS_LAB_FS_SECCOMP_OP_GET_NOTIF_SIZES, 0, 0) != -1 ||
        errno != EFAULT) {
        return 11;
    }
    if (syscall(MINIOS_LAB_FS_SECCOMP_SYSCALL_NUMBER, MINIOS_LAB_FS_SECCOMP_OP_STRICT, 0, 1) != -1 || errno != EINVAL) {
        return 12;
    }
    if (syscall(MINIOS_LAB_FS_SECCOMP_SYSCALL_NUMBER, MINIOS_LAB_FS_SECCOMP_OP_UNKNOWN, 0, 0) != -1 ||
        errno != EINVAL) {
        return 13;
    }
    LabSockFilter allow_filter[] = {{MINIOS_LAB_FS_SECCOMP_RET_K, 0, 0, MINIOS_LAB_FS_SECCOMP_RET_ALLOW}};
    auto valid_prog = make_sock_fprog(allow_filter, 1);
    if (syscall(MINIOS_LAB_FS_SECCOMP_SYSCALL_NUMBER, MINIOS_LAB_FS_SECCOMP_OP_FILTER,
                MINIOS_LAB_FS_SECCOMP_FILTER_UNKNOWN_FLAG, reinterpret_cast<unsigned long>(&valid_prog)) != -1 ||
        errno != EINVAL) {
        return 14;
    }
    auto empty = make_sock_fprog(allow_filter, 0);
    if (prctl(PR_SET_SECCOMP, MINIOS_LAB_FS_SECCOMP_MODE_FILTER, reinterpret_cast<unsigned long>(&empty), 0, 0) != -1 ||
        errno != EINVAL) {
        return 15;
    }
    if (prctl(PR_SET_SECCOMP, MINIOS_LAB_FS_SECCOMP_MODE_FILTER, 0, 0, 0) != -1 || errno != EFAULT) {
        return 16;
    }
    auto no_insns = make_sock_fprog(nullptr, 1);
    if (prctl(PR_SET_SECCOMP, MINIOS_LAB_FS_SECCOMP_MODE_FILTER, reinterpret_cast<unsigned long>(&no_insns), 0, 0) !=
            -1 ||
        errno != EINVAL) {
        return 17;
    }
    auto bad_insns = make_sock_fprog(reinterpret_cast<LabSockFilter*>(1), 1);
    if (prctl(PR_SET_SECCOMP, MINIOS_LAB_FS_SECCOMP_MODE_FILTER, reinterpret_cast<unsigned long>(&bad_insns), 0, 0) !=
            -1 ||
        errno != EFAULT) {
        return 18;
    }
    LabSockFilter bad_opcode[] = {{0xFFFF, 0, 0, 0},
                                  {MINIOS_LAB_FS_SECCOMP_RET_K, 0, 0, MINIOS_LAB_FS_SECCOMP_RET_ALLOW}};
    auto bad_opcode_prog = make_sock_fprog(bad_opcode, 2);
    if (prctl(PR_SET_SECCOMP, MINIOS_LAB_FS_SECCOMP_MODE_FILTER, reinterpret_cast<unsigned long>(&bad_opcode_prog), 0,
              0) != -1 ||
        errno != EINVAL) {
        return 19;
    }
    LabSockFilter bad_jump[] = {{MINIOS_LAB_FS_SECCOMP_JMP_JEQ_K, 5, 0, MINIOS_LAB_FS_SECCOMP_SYSCALL_GETPID},
                                {MINIOS_LAB_FS_SECCOMP_RET_K, 0, 0, MINIOS_LAB_FS_SECCOMP_RET_ALLOW}};
    auto bad_jump_prog = make_sock_fprog(bad_jump, 2);
    if (prctl(PR_SET_SECCOMP, MINIOS_LAB_FS_SECCOMP_MODE_FILTER, reinterpret_cast<unsigned long>(&bad_jump_prog), 0,
              0) != -1 ||
        errno != EINVAL) {
        return 20;
    }
    LabSockFilter no_ret[] = {{MINIOS_LAB_FS_SECCOMP_LD_IMM, 0, 0, 0}};
    auto no_ret_prog = make_sock_fprog(no_ret, 1);
    if (prctl(PR_SET_SECCOMP, MINIOS_LAB_FS_SECCOMP_MODE_FILTER, reinterpret_cast<unsigned long>(&no_ret_prog), 0, 0) !=
            -1 ||
        errno != EINVAL) {
        return 21;
    }
    LabSockFilter div_zero[] = {{MINIOS_LAB_FS_SECCOMP_ALU_DIV_K, 0, 0, 0},
                                {MINIOS_LAB_FS_SECCOMP_RET_K, 0, 0, MINIOS_LAB_FS_SECCOMP_RET_ALLOW}};
    auto div_zero_prog = make_sock_fprog(div_zero, 2);
    if (prctl(PR_SET_SECCOMP, MINIOS_LAB_FS_SECCOMP_MODE_FILTER, reinterpret_cast<unsigned long>(&div_zero_prog), 0,
              0) != -1 ||
        errno != EINVAL) {
        return 22;
    }
    LabSockFilter invalid_mod[] = {{MINIOS_LAB_FS_SECCOMP_ALU_MOD_K, 0, 0, 1},
                                   {MINIOS_LAB_FS_SECCOMP_RET_K, 0, 0, MINIOS_LAB_FS_SECCOMP_RET_ALLOW}};
    auto invalid_mod_prog = make_sock_fprog(invalid_mod, 2);
    if (prctl(PR_SET_SECCOMP, MINIOS_LAB_FS_SECCOMP_MODE_FILTER, reinterpret_cast<unsigned long>(&invalid_mod_prog), 0,
              0) != -1 ||
        errno != EINVAL) {
        return 23;
    }
    LabSockFilter uninit_mem[] = {{MINIOS_LAB_FS_SECCOMP_LD_MEM, 0, 0, 0},
                                  {MINIOS_LAB_FS_SECCOMP_RET_K, 0, 0, MINIOS_LAB_FS_SECCOMP_RET_ALLOW}};
    auto uninit_mem_prog = make_sock_fprog(uninit_mem, 2);
    if (prctl(PR_SET_SECCOMP, MINIOS_LAB_FS_SECCOMP_MODE_FILTER, reinterpret_cast<unsigned long>(&uninit_mem_prog), 0,
              0) != -1 ||
        errno != EINVAL) {
        return 24;
    }
    LabSockFilter deny_pid[] = {
        {MINIOS_LAB_FS_SECCOMP_LD_W_ABS, 0, 0, MINIOS_LAB_FS_SECCOMP_ARCH_DATA_OFFSET},
        {MINIOS_LAB_FS_SECCOMP_JMP_JEQ_K, 1, 0, MINIOS_LAB_FS_SECCOMP_AUDIT_ARCH_RISCV64},
        {MINIOS_LAB_FS_SECCOMP_RET_K, 0, 0, MINIOS_LAB_FS_SECCOMP_RET_KILL_PROCESS},
        {MINIOS_LAB_FS_SECCOMP_LD_W_ABS, 0, 0, MINIOS_LAB_FS_SECCOMP_NR_DATA_OFFSET},
        {MINIOS_LAB_FS_SECCOMP_ST, 0, 0, 0},
        {MINIOS_LAB_FS_SECCOMP_LDX_IMM, 0, 0, MINIOS_LAB_FS_SECCOMP_SYSCALL_GETPID},
        {MINIOS_LAB_FS_SECCOMP_LD_MEM, 0, 0, 0},
        {MINIOS_LAB_FS_SECCOMP_ALU_XOR_X, 0, 0, 0},
        {MINIOS_LAB_FS_SECCOMP_JMP_JEQ_K, 0, 1, 0},
        {MINIOS_LAB_FS_SECCOMP_RET_K, 0, 0, MINIOS_LAB_FS_SECCOMP_RET_ERRNO | 1U},
        {MINIOS_LAB_FS_SECCOMP_RET_K, 0, 0, MINIOS_LAB_FS_SECCOMP_RET_ALLOW},
    };
    auto deny_pid_prog = make_sock_fprog(deny_pid, sizeof(deny_pid) / sizeof(deny_pid[0]));
    if (prctl(PR_SET_SECCOMP, MINIOS_LAB_FS_SECCOMP_MODE_FILTER, reinterpret_cast<unsigned long>(&deny_pid_prog), 0,
              0) != 0) {
        return 25;
    }
    if (prctl(PR_GET_SECCOMP, 0, 0, 0, 0) != 2) {
        return 26;
    }
    char status[2048]{};
    size_t length = 0;
    if (!read_status_text("/proc/self/status", status, sizeof(status), length)) {
        return 27;
    }
    if (!status_number_equals(status, "Seccomp:", 2)) {
        return 28;
    }
    if (!status_number_equals(status, "Seccomp_filters:", 1)) {
        return 29;
    }
    if (!status_number_equals(status, "NoNewPrivs:", 1)) {
        return 30;
    }
    errno = 0;
    if (syscall(SYS_getpid) != -1 || errno != EPERM) {
        return 31;
    }
    if (syscall(SYS_getppid) < 0) {
        return 32;
    }
    LabSockFilter deny_ppid[] = {
        {MINIOS_LAB_FS_SECCOMP_LD_W_ABS, 0, 0, 0},
        {MINIOS_LAB_FS_SECCOMP_JMP_JEQ_K, 0, 1, MINIOS_LAB_FS_SECCOMP_SYSCALL_GETPPID},
        {MINIOS_LAB_FS_SECCOMP_RET_K, 0, 0, MINIOS_LAB_FS_SECCOMP_RET_ERRNO | 2U},
        {MINIOS_LAB_FS_SECCOMP_RET_K, 0, 0, MINIOS_LAB_FS_SECCOMP_RET_ALLOW},
    };
    auto deny_ppid_prog = make_sock_fprog(deny_ppid, 4);
    const auto grandchild = fork();
    if (grandchild < 0) {
        return 33;
    }
    if (!grandchild) {
        errno = 0;
        if (syscall(SYS_getpid) != -1 || errno != EPERM) {
            _exit(1);
        }
        if (syscall(MINIOS_LAB_FS_SECCOMP_SYSCALL_NUMBER, MINIOS_LAB_FS_SECCOMP_OP_FILTER, 0,
                    reinterpret_cast<unsigned long>(&deny_ppid_prog)) != 0) {
            _exit(2);
        }
        errno = 0;
        _exit(syscall(SYS_getppid) == -1 && errno == ENOENT ? 0 : 3);
    }
    int32_t child_status = 0;
    if (waitpid(grandchild, &child_status, 0) != grandchild) {
        return 34;
    }
    if (!WIFEXITED(child_status) || WEXITSTATUS(child_status) != 0) {
        return 35;
    }
    if (syscall(SYS_getppid) < 0) {
        return 36;
    }
    const auto installed = syscall(MINIOS_LAB_FS_SECCOMP_SYSCALL_NUMBER, MINIOS_LAB_FS_SECCOMP_OP_FILTER, 0,
                                   reinterpret_cast<unsigned long>(&deny_ppid_prog));
    if (installed != 0) {
        return 36;
    }
    if (prctl(PR_GET_SECCOMP, 0, 0, 0, 0) != 2) {
        return 37;
    }
    memset(status, 0, sizeof(status));
    if (!read_status_text("/proc/self/status", status, sizeof(status), length)) {
        return 38;
    }
    if (!status_number_equals(status, "Seccomp_filters:", 2)) {
        return 39;
    }
    errno = 0;
    if (syscall(SYS_getpid) != -1 || errno != EPERM) {
        return 40;
    }
    errno = 0;
    if (syscall(SYS_getppid) != -1 || errno != ENOENT) {
        return 41;
    }
    return 0;
}

int32_t procinfo_seccomp_permission_child() {
    if (setresgid(MINIOS_LAB_FS_SECCOMP_UNPRIVILEGED_ID, MINIOS_LAB_FS_SECCOMP_UNPRIVILEGED_ID,
                  MINIOS_LAB_FS_SECCOMP_UNPRIVILEGED_ID) != 0) {
        return 1;
    }
    if (setresuid(MINIOS_LAB_FS_SECCOMP_UNPRIVILEGED_ID, MINIOS_LAB_FS_SECCOMP_UNPRIVILEGED_ID,
                  MINIOS_LAB_FS_SECCOMP_UNPRIVILEGED_ID) != 0) {
        return 2;
    }
    LabSockFilter allow_filter[] = {{MINIOS_LAB_FS_SECCOMP_RET_K, 0, 0, MINIOS_LAB_FS_SECCOMP_RET_ALLOW}};
    auto valid_prog = make_sock_fprog(allow_filter, 1);
    if (prctl(PR_SET_SECCOMP, MINIOS_LAB_FS_SECCOMP_MODE_FILTER, reinterpret_cast<unsigned long>(&valid_prog), 0, 0) !=
            -1 ||
        errno != EACCES) {
        return 3;
    }
    if (syscall(MINIOS_LAB_FS_SECCOMP_SYSCALL_NUMBER, MINIOS_LAB_FS_SECCOMP_OP_FILTER, 0,
                reinterpret_cast<unsigned long>(&valid_prog)) != -1 ||
        errno != EACCES) {
        return 4;
    }
    if (syscall(MINIOS_LAB_FS_SECCOMP_SYSCALL_NUMBER, MINIOS_LAB_FS_SECCOMP_OP_STRICT, 0, 0) != 0) {
        return 5;
    }
    syscall(SYS_exit, 0);
    return 6;
}

int32_t procinfo_seccomp_strict_allowed_child(int fd) {
    if (prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0) {
        return 1;
    }
    if (prctl(PR_SET_SECCOMP, MINIOS_LAB_FS_SECCOMP_MODE_STRICT, 0, 0, 0) != 0) {
        return 2;
    }
    const char byte = 's';
    if (syscall(SYS_write, fd, &byte, 1) != 1) {
        return 3;
    }
    syscall(SYS_exit, 0);
    return 4;
}

int32_t procinfo_seccomp_strict_kill_child() {
    if (prctl(PR_SET_SECCOMP, MINIOS_LAB_FS_SECCOMP_MODE_STRICT, 0, 0, 0) != 0) {
        return 1;
    }
    (void)syscall(SYS_getpid);
    return 2;
}

struct LabSeccompTrapRecord {
    volatile sig_atomic_t count;
    volatile sig_atomic_t number;
    volatile sig_atomic_t code;
    volatile sig_atomic_t error;
    volatile sig_atomic_t syscall;
    volatile sig_atomic_t arch;
    volatile uintptr_t call_addr;
};

LabSeccompTrapRecord g_lab_seccomp_trap{};

void lab_seccomp_trap_handler(int32_t sig, siginfo_t* info, void*) {
    g_lab_seccomp_trap.number = sig;
    g_lab_seccomp_trap.code = info->si_code;
    g_lab_seccomp_trap.error = info->si_errno;
    g_lab_seccomp_trap.syscall = info->si_syscall;
    g_lab_seccomp_trap.arch = static_cast<sig_atomic_t>(info->si_arch);
    g_lab_seccomp_trap.call_addr = reinterpret_cast<uintptr_t>(info->si_call_addr);
    g_lab_seccomp_trap.count = g_lab_seccomp_trap.count + 1;
}

int32_t procinfo_seccomp_trap_handler_child() {
    constexpr uint32_t MINIOS_LAB_FS_SECCOMP_TRAP_DATA = 0x1234U;
    constexpr uint32_t MINIOS_LAB_FS_SECCOMP_TRAP_ARCH = 0xC00000F3U;
    g_lab_seccomp_trap = {};
    struct sigaction action{};
    action.sa_sigaction = lab_seccomp_trap_handler;
    action.sa_flags = SA_SIGINFO;
    sigemptyset(&action.sa_mask);
    if (sigaction(SIGSYS, &action, nullptr) != 0) {
        return 1;
    }
    if (prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0) {
        return 2;
    }
    LabSockFilter filter[] = {
        {MINIOS_LAB_FS_SECCOMP_LD_W_ABS, 0, 0, 0},
        {MINIOS_LAB_FS_SECCOMP_JMP_JEQ_K, 0, 1, MINIOS_LAB_FS_SECCOMP_SYSCALL_GETPID},
        {MINIOS_LAB_FS_SECCOMP_RET_K, 0, 0, MINIOS_LAB_FS_SECCOMP_RET_TRAP | MINIOS_LAB_FS_SECCOMP_TRAP_DATA},
        {MINIOS_LAB_FS_SECCOMP_RET_K, 0, 0, MINIOS_LAB_FS_SECCOMP_RET_ALLOW},
    };
    auto program = make_sock_fprog(filter, 4);
    if (prctl(PR_SET_SECCOMP, MINIOS_LAB_FS_SECCOMP_MODE_FILTER, reinterpret_cast<unsigned long>(&program), 0, 0) !=
        0) {
        return 3;
    }
    const auto first_argument = static_cast<unsigned long>(0x12345678UL);
    const auto second_argument = static_cast<unsigned long>(0x23456789UL);
    if (syscall(SYS_getpid, first_argument) != static_cast<long>(first_argument)) {
        return 4;
    }
    if (g_lab_seccomp_trap.count != 1 || g_lab_seccomp_trap.number != SIGSYS) {
        return 5;
    }
    if (g_lab_seccomp_trap.code != static_cast<sig_atomic_t>(MINIOS_LAB_FS_SECCOMP_TRAP_SI_CODE) ||
        g_lab_seccomp_trap.error != static_cast<sig_atomic_t>(MINIOS_LAB_FS_SECCOMP_TRAP_DATA)) {
        return 5;
    }
    if (g_lab_seccomp_trap.syscall != static_cast<sig_atomic_t>(MINIOS_LAB_FS_SECCOMP_SYSCALL_GETPID) ||
        static_cast<uint32_t>(g_lab_seccomp_trap.arch) != MINIOS_LAB_FS_SECCOMP_TRAP_ARCH) {
        return 5;
    }
    if (g_lab_seccomp_trap.call_addr == 0) {
        return 5;
    }
    if (syscall(SYS_getpid, second_argument) != static_cast<long>(second_argument) || g_lab_seccomp_trap.count != 2) {
        return 6;
    }
    return syscall(SYS_getppid) >= 0 ? 0 : 7;
}

int32_t procinfo_seccomp_flags_child() {
    if (prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0) {
        return 1;
    }
    LabSockFilter filter[] = {
        {MINIOS_LAB_FS_SECCOMP_LD_W_ABS, 0, 0, 0},
        {MINIOS_LAB_FS_SECCOMP_JMP_JEQ_K, 0, 1, MINIOS_LAB_FS_SECCOMP_SYSCALL_GETPID},
        {MINIOS_LAB_FS_SECCOMP_RET_K, 0, 0, MINIOS_LAB_FS_SECCOMP_RET_ERRNO | 1U},
        {MINIOS_LAB_FS_SECCOMP_RET_K, 0, 0, MINIOS_LAB_FS_SECCOMP_RET_ALLOW},
    };
    auto program = make_sock_fprog(filter, 4);
    const auto flags = MINIOS_LAB_FS_SECCOMP_FILTER_FLAG_TSYNC | MINIOS_LAB_FS_SECCOMP_FILTER_FLAG_SPEC_ALLOW;
    if (syscall(MINIOS_LAB_FS_SECCOMP_SYSCALL_NUMBER, MINIOS_LAB_FS_SECCOMP_OP_FILTER, flags,
                reinterpret_cast<unsigned long>(&program)) != 0) {
        return 2;
    }
    errno = 0;
    if (syscall(SYS_getpid) != -1 || errno != EPERM) {
        return 3;
    }
    if (syscall(SYS_getppid) < 0) {
        return 4;
    }
    return 0;
}

volatile sig_atomic_t g_lab_kill_thread_stage = 0;

void* lab_kill_thread_worker(void*) {
    g_lab_kill_thread_stage = 1;
    (void)syscall(SYS_getpid);
    g_lab_kill_thread_stage = 2;
    return nullptr;
}

int32_t procinfo_seccomp_kill_thread_multithread_child() {
    if (prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0) {
        return 1;
    }
    LabSockFilter filter[] = {
        {MINIOS_LAB_FS_SECCOMP_LD_W_ABS, 0, 0, 0},
        {MINIOS_LAB_FS_SECCOMP_JMP_JEQ_K, 0, 1, MINIOS_LAB_FS_SECCOMP_SYSCALL_GETPID},
        {MINIOS_LAB_FS_SECCOMP_RET_K, 0, 0, MINIOS_LAB_FS_SECCOMP_RET_KILL_THREAD},
        {MINIOS_LAB_FS_SECCOMP_RET_K, 0, 0, MINIOS_LAB_FS_SECCOMP_RET_ALLOW},
    };
    auto program = make_sock_fprog(filter, 4);
    if (prctl(PR_SET_SECCOMP, MINIOS_LAB_FS_SECCOMP_MODE_FILTER, reinterpret_cast<unsigned long>(&program), 0, 0) !=
        0) {
        return 2;
    }
    g_lab_kill_thread_stage = 0;
    pthread_t worker{};
    if (pthread_create(&worker, nullptr, lab_kill_thread_worker, nullptr) != 0) {
        return 3;
    }
    for (int32_t attempt = 0; attempt < 1000 && g_lab_kill_thread_stage == 0; ++attempt) {
        sched_yield();
    }
    if (g_lab_kill_thread_stage == 0) {
        return 4;
    }
    wait_monotonic_ns(5000000);
    return g_lab_kill_thread_stage == 1 ? 0 : 5;
}

int32_t procinfo_seccomp_action_filter_child(uint32_t action) {
    if (prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0) {
        return 1;
    }
    LabSockFilter filter[] = {
        {MINIOS_LAB_FS_SECCOMP_LD_W_ABS, 0, 0, 0},
        {MINIOS_LAB_FS_SECCOMP_JMP_JEQ_K, 0, 1, MINIOS_LAB_FS_SECCOMP_SYSCALL_GETPID},
        {MINIOS_LAB_FS_SECCOMP_RET_K, 0, 0, action},
        {MINIOS_LAB_FS_SECCOMP_RET_K, 0, 0, MINIOS_LAB_FS_SECCOMP_RET_ALLOW},
    };
    auto program = make_sock_fprog(filter, 4);
    if (prctl(PR_SET_SECCOMP, MINIOS_LAB_FS_SECCOMP_MODE_FILTER, reinterpret_cast<unsigned long>(&program), 0, 0) !=
        0) {
        return 2;
    }
    if (action == MINIOS_LAB_FS_SECCOMP_RET_LOG) {
        if (syscall(SYS_getpid) < 0) {
            return 3;
        }
        return 0;
    }
    errno = 0;
    if (syscall(SYS_getpid) != -1 || errno != ENOSYS) {
        return 3;
    }
    if (syscall(SYS_getppid) < 0) {
        return 4;
    }
    return 0;
}

int32_t procinfo_seccomp_trace_target_child() {
    if (syscall(MINIOS_LAB_FS_SECCOMP_SYSCALL_PTRACE, MINIOS_LAB_FS_SECCOMP_PTRACE_TRACEME, 0, 0, 0) != 0) {
        return 1;
    }
    if (raise(SIGSTOP) != 0) {
        return 2;
    }
    if (prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0) {
        return 3;
    }
    LabSockFilter filter[] = {
        {MINIOS_LAB_FS_SECCOMP_LD_W_ABS, 0, 0, 0},
        {MINIOS_LAB_FS_SECCOMP_JMP_JEQ_K, 0, 1, MINIOS_LAB_FS_SECCOMP_SYSCALL_GETPID},
        {MINIOS_LAB_FS_SECCOMP_RET_K, 0, 0, MINIOS_LAB_FS_SECCOMP_RET_TRACE | MINIOS_LAB_FS_SECCOMP_PTRACE_TRACE_DATA},
        {MINIOS_LAB_FS_SECCOMP_RET_K, 0, 0, MINIOS_LAB_FS_SECCOMP_RET_ALLOW},
    };
    auto program = make_sock_fprog(filter, 4);
    if (prctl(PR_SET_SECCOMP, MINIOS_LAB_FS_SECCOMP_MODE_FILTER, reinterpret_cast<unsigned long>(&program), 0, 0) !=
        0) {
        return 4;
    }
    errno = 0;
    const auto result = syscall(SYS_getpid);
    if (result != static_cast<long>(MINIOS_LAB_FS_SECCOMP_PTRACE_SPOOF_VALUE)) {
        return 5;
    }
    return 0;
}

int32_t procinfo_seccomp_trace_tracer_scenario() {
    const auto child = fork();
    if (child < 0) {
        return 1;
    }
    if (!child) {
        _exit(procinfo_seccomp_trace_target_child());
    }
    int32_t status = 0;
    if (waitpid(child, &status, WUNTRACED) != child) {
        return 2;
    }
    if (!WIFSTOPPED(status) || WSTOPSIG(status) != SIGSTOP) {
        return 3;
    }
    if (syscall(MINIOS_LAB_FS_SECCOMP_SYSCALL_PTRACE, MINIOS_LAB_FS_SECCOMP_PTRACE_SETOPTIONS, child, 0,
                MINIOS_LAB_FS_SECCOMP_PTRACE_O_TRACESECCOMP) != 0) {
        return 4;
    }
    if (syscall(MINIOS_LAB_FS_SECCOMP_SYSCALL_PTRACE, MINIOS_LAB_FS_SECCOMP_PTRACE_CONT, child, 0, 0) != 0) {
        return 5;
    }
    status = 0;
    if (waitpid(child, &status, 0) != child) {
        return 6;
    }
    if (!WIFSTOPPED(status) || WSTOPSIG(status) != SIGTRAP) {
        return 7;
    }
    if ((static_cast<uint32_t>(status) >> 16) != MINIOS_LAB_FS_SECCOMP_PTRACE_EVENT_SECCOMP) {
        return 8;
    }
    siginfo_t seccomp_info{};
    if (syscall(MINIOS_LAB_FS_SECCOMP_SYSCALL_PTRACE, MINIOS_LAB_FS_PTRACE_GETSIGINFO_REQUEST, child, 0,
                &seccomp_info) != 0) {
        return 17;
    }
    const auto seccomp_code =
        static_cast<int32_t>((MINIOS_LAB_FS_SECCOMP_PTRACE_EVENT_SECCOMP << 8) | static_cast<uint32_t>(SIGTRAP));
    if (seccomp_info.si_signo != SIGTRAP || seccomp_info.si_code != seccomp_code) {
        return 17;
    }
    if (seccomp_info.si_pid != child || seccomp_info.si_uid != static_cast<uint32_t>(getuid())) {
        return 17;
    }
    LabPtraceSyscallInfo seccomp_syscall_info{};
    const auto seccomp_syscall_size =
        syscall(MINIOS_LAB_FS_SECCOMP_SYSCALL_PTRACE, MINIOS_LAB_FS_PTRACE_GET_SYSCALL_INFO_REQUEST, child,
                MINIOS_LAB_FS_PTRACE_SYSCALL_INFO_BYTES, &seccomp_syscall_info);
    if (seccomp_syscall_size != MINIOS_LAB_FS_PTRACE_SYSCALL_INFO_SECCOMP_BYTES) {
        return 18;
    }
    if (seccomp_syscall_info.op != MINIOS_LAB_FS_PTRACE_SYSCALL_INFO_SECCOMP ||
        seccomp_syscall_info.arch != MINIOS_LAB_FS_SECCOMP_AUDIT_ARCH_RISCV64) {
        return 19;
    }
    if (seccomp_syscall_info.seccomp.nr != MINIOS_LAB_FS_SECCOMP_SYSCALL_GETPID ||
        seccomp_syscall_info.seccomp.ret_data != MINIOS_LAB_FS_SECCOMP_PTRACE_TRACE_DATA) {
        return 19;
    }
    uint64_t message = 0;
    if (syscall(MINIOS_LAB_FS_SECCOMP_SYSCALL_PTRACE, MINIOS_LAB_FS_SECCOMP_PTRACE_GETEVENTMSG, child, 0, &message) !=
        0) {
        return 9;
    }
    if (message != MINIOS_LAB_FS_SECCOMP_PTRACE_TRACE_DATA) {
        return 10;
    }
    uint64_t regs[32]{};
    LabPtraceIovec iovec{reinterpret_cast<uint64_t>(regs), sizeof(regs)};
    if (syscall(MINIOS_LAB_FS_SECCOMP_SYSCALL_PTRACE, MINIOS_LAB_FS_SECCOMP_PTRACE_GETREGSET, child,
                MINIOS_LAB_FS_SECCOMP_PTRACE_NT_PRSTATUS, &iovec) != 0) {
        return 11;
    }
    if (iovec.length != sizeof(regs) || regs[MINIOS_LAB_FS_SECCOMP_PTRACE_NUMBER_REGISTER] != SYS_getpid) {
        return 12;
    }
    regs[MINIOS_LAB_FS_SECCOMP_PTRACE_NUMBER_REGISTER] = static_cast<uint64_t>(-1);
    regs[MINIOS_LAB_FS_SECCOMP_PTRACE_RETURN_REGISTER] = MINIOS_LAB_FS_SECCOMP_PTRACE_SPOOF_VALUE;
    iovec.length = sizeof(regs);
    if (syscall(MINIOS_LAB_FS_SECCOMP_SYSCALL_PTRACE, MINIOS_LAB_FS_SECCOMP_PTRACE_SETREGSET, child,
                MINIOS_LAB_FS_SECCOMP_PTRACE_NT_PRSTATUS, &iovec) != 0) {
        return 13;
    }
    if (syscall(MINIOS_LAB_FS_SECCOMP_SYSCALL_PTRACE, MINIOS_LAB_FS_SECCOMP_PTRACE_CONT, child, 0, 0) != 0) {
        return 14;
    }
    status = 0;
    if (waitpid(child, &status, 0) != child) {
        return 15;
    }
    if (!WIFEXITED(status) || WEXITSTATUS(status) != 0) {
        return 16;
    }
    return 0;
}

volatile uint64_t g_lab_ptrace_shared_value = 0;
volatile uint64_t g_lab_ptrace_attach_flag = 0;
volatile uint64_t g_lab_ptrace_seize_flag = 0;
volatile int32_t g_lab_ptrace_seize_event_go = 0;
volatile int32_t g_lab_ptrace_listen_spin = 1;
volatile sig_atomic_t g_lab_ptrace_usr1_seen = 0;
volatile int32_t g_lab_ptrace_siginfo_seen = 0;
volatile int32_t g_lab_ptrace_fault_siginfo_seen = 0;

void lab_ptrace_usr1_handler(int32_t) {
    g_lab_ptrace_usr1_seen = 1;
}

void lab_ptrace_fault_siginfo_handler(int32_t signal, siginfo_t* info, void*) {
    const auto valid = signal == SIGSEGV && info != nullptr;
    const auto fields = valid && info->si_signo == SIGSEGV && info->si_code == SEGV_MAPERR;
    const auto modified = fields && info->si_errno == MINIOS_LAB_FS_PTRACE_SIGINFO_ERRNO;
    g_lab_ptrace_fault_siginfo_seen = modified ? 1 : 0;
    _exit(g_lab_ptrace_fault_siginfo_seen != 0 ? 0 : 2);
}

void lab_ptrace_siginfo_handler(int32_t signal, siginfo_t* info, void*) {
    if (signal != SIGUSR1 || info == nullptr) {
        return;
    }
    if (info->si_signo != SIGUSR1 || info->si_code != SI_QUEUE) {
        return;
    }
    if (info->si_errno != MINIOS_LAB_FS_PTRACE_SIGINFO_ERRNO) {
        return;
    }
    if (info->si_pid != MINIOS_LAB_FS_PTRACE_SIGINFO_FAKE_PID) {
        return;
    }
    if (info->si_uid != static_cast<uint32_t>(MINIOS_LAB_FS_PTRACE_SIGINFO_FAKE_UID)) {
        return;
    }
    if (reinterpret_cast<uint64_t>(info->si_value.sival_ptr) != MINIOS_LAB_FS_PTRACE_SIGINFO_VALUE) {
        return;
    }
    g_lab_ptrace_siginfo_seen = 1;
}

long procinfo_ptrace_call(uint32_t request, int32_t pid, uint64_t address, uint64_t data) {
    return syscall(MINIOS_LAB_FS_SECCOMP_SYSCALL_PTRACE, static_cast<long>(request), static_cast<long>(pid),
                   static_cast<long>(address), static_cast<long>(data));
}

bool procinfo_ptrace_get_regs(int32_t pid, uint64_t (&regs)[32]) {
    LabPtraceIovec iovec{reinterpret_cast<uint64_t>(regs), sizeof(regs)};
    if (procinfo_ptrace_call(MINIOS_LAB_FS_SECCOMP_PTRACE_GETREGSET, pid, MINIOS_LAB_FS_SECCOMP_PTRACE_NT_PRSTATUS,
                             reinterpret_cast<uint64_t>(&iovec)) != 0) {
        return false;
    }
    return iovec.length == sizeof(regs);
}

bool procinfo_ptrace_set_regs(int32_t pid, uint64_t (&regs)[32]) {
    LabPtraceIovec iovec{reinterpret_cast<uint64_t>(regs), sizeof(regs)};
    return procinfo_ptrace_call(MINIOS_LAB_FS_SECCOMP_PTRACE_SETREGSET, pid, MINIOS_LAB_FS_SECCOMP_PTRACE_NT_PRSTATUS,
                                reinterpret_cast<uint64_t>(&iovec)) == 0;
}

bool procinfo_ptrace_get_siginfo(int32_t pid, siginfo_t& info) {
    memset(&info, 0, sizeof(info));
    return procinfo_ptrace_call(MINIOS_LAB_FS_PTRACE_GETSIGINFO_REQUEST, pid, 0, reinterpret_cast<uint64_t>(&info)) ==
           0;
}

bool procinfo_ptrace_set_siginfo(int32_t pid, siginfo_t& info) {
    return procinfo_ptrace_call(MINIOS_LAB_FS_PTRACE_SETSIGINFO_REQUEST, pid, 0, reinterpret_cast<uint64_t>(&info)) ==
           0;
}

long procinfo_ptrace_get_syscall_info(int32_t pid, uint32_t size, LabPtraceSyscallInfo& info) {
    memset(&info, 0, sizeof(info));
    return procinfo_ptrace_call(MINIOS_LAB_FS_PTRACE_GET_SYSCALL_INFO_REQUEST, pid, size,
                                reinterpret_cast<uint64_t>(&info));
}

long procinfo_ptrace_regset_get(int32_t pid, uint32_t note, void* base, uint64_t& length) {
    LabPtraceIovec iovec{reinterpret_cast<uint64_t>(base), length};
    const auto result =
        procinfo_ptrace_call(MINIOS_LAB_FS_SECCOMP_PTRACE_GETREGSET, pid, note, reinterpret_cast<uint64_t>(&iovec));
    length = iovec.length;
    return result;
}

long procinfo_ptrace_regset_set(int32_t pid, uint32_t note, void* base, uint64_t& length) {
    LabPtraceIovec iovec{reinterpret_cast<uint64_t>(base), length};
    const auto result =
        procinfo_ptrace_call(MINIOS_LAB_FS_SECCOMP_PTRACE_SETREGSET, pid, note, reinterpret_cast<uint64_t>(&iovec));
    length = iovec.length;
    return result;
}

bool procinfo_ptrace_get_fpregs(int32_t pid, LabPtraceFpstate& state, uint64_t& length) {
    return procinfo_ptrace_regset_get(pid, MINIOS_LAB_FS_PTRACE_NT_PRFPREG, &state, length) == 0;
}

bool procinfo_wait_stopped(pid_t child, int32_t expected_signal, int32_t& status) {
    status = 0;
    if (waitpid(child, &status, 0) != child) {
        return false;
    }
    if (!WIFSTOPPED(status)) {
        return false;
    }
    return WSTOPSIG(status) == expected_signal;
}

bool procinfo_wait_exited(pid_t child, int32_t expected_code, int32_t& status) {
    status = 0;
    if (waitpid(child, &status, 0) != child) {
        return false;
    }
    if (!WIFEXITED(status)) {
        return false;
    }
    return WEXITSTATUS(status) == expected_code;
}

int32_t procinfo_ptrace_peek_scenario() {
    g_lab_ptrace_shared_value = MINIOS_LAB_FS_PTRACE_SHARED_INITIAL;
    const auto child = fork();
    if (child < 0) {
        return 1;
    }
    if (!child) {
        if (procinfo_ptrace_call(MINIOS_LAB_FS_SECCOMP_PTRACE_TRACEME, 0, 0, 0) != 0) {
            _exit(1);
        }
        if (raise(SIGSTOP) != 0) {
            _exit(2);
        }
        _exit(g_lab_ptrace_shared_value == MINIOS_LAB_FS_PTRACE_SHARED_POKED ? MINIOS_LAB_FS_PTRACE_PEEK_EXIT_CODE : 3);
    }
    int32_t status = 0;
    if (!procinfo_wait_stopped(child, SIGSTOP, status)) {
        return 2;
    }
    uint64_t value = 0;
    if (procinfo_ptrace_call(MINIOS_LAB_FS_PTRACE_PEEKDATA_REQUEST, child,
                             reinterpret_cast<uint64_t>(&g_lab_ptrace_shared_value),
                             reinterpret_cast<uint64_t>(&value)) != 0) {
        return 3;
    }
    if (value != MINIOS_LAB_FS_PTRACE_SHARED_INITIAL) {
        return 4;
    }
    if (procinfo_ptrace_call(MINIOS_LAB_FS_PTRACE_POKEDATA_REQUEST, child,
                             reinterpret_cast<uint64_t>(&g_lab_ptrace_shared_value),
                             MINIOS_LAB_FS_PTRACE_SHARED_POKED) != 0) {
        return 5;
    }
    if (procinfo_ptrace_call(MINIOS_LAB_FS_SECCOMP_PTRACE_CONT, child, 0, 0) != 0) {
        return 6;
    }
    if (!procinfo_wait_exited(child, MINIOS_LAB_FS_PTRACE_PEEK_EXIT_CODE, status)) {
        return 7;
    }
    return 0;
}

int32_t procinfo_ptrace_signal_scenario() {
    const auto child = fork();
    if (child < 0) {
        return 1;
    }
    if (!child) {
        signal(SIGUSR1, SIG_IGN);
        if (procinfo_ptrace_call(MINIOS_LAB_FS_SECCOMP_PTRACE_TRACEME, 0, 0, 0) != 0) {
            _exit(1);
        }
        if (kill(getpid(), SIGUSR1) != 0) {
            _exit(2);
        }
        _exit(MINIOS_LAB_FS_PTRACE_SIGNAL_EXIT_CODE);
    }
    int32_t status = 0;
    if (!procinfo_wait_stopped(child, SIGUSR1, status)) {
        return 2;
    }
    LabPtraceSyscallInfo signal_info{};
    if (procinfo_ptrace_get_syscall_info(child, MINIOS_LAB_FS_PTRACE_SYSCALL_INFO_BYTES, signal_info) !=
        MINIOS_LAB_FS_PTRACE_SYSCALL_INFO_NONE_BYTES) {
        return 9;
    }
    if (signal_info.op != MINIOS_LAB_FS_PTRACE_SYSCALL_INFO_NONE ||
        signal_info.arch != MINIOS_LAB_FS_SECCOMP_AUDIT_ARCH_RISCV64) {
        return 10;
    }
    if (procinfo_ptrace_call(MINIOS_LAB_FS_SECCOMP_PTRACE_CONT, child, 0, 0) != 0) {
        return 3;
    }
    if (!procinfo_wait_exited(child, MINIOS_LAB_FS_PTRACE_SIGNAL_EXIT_CODE, status)) {
        return 4;
    }
    g_lab_ptrace_usr1_seen = 0;
    const auto detached = fork();
    if (detached < 0) {
        return 5;
    }
    if (!detached) {
        signal(SIGUSR1, lab_ptrace_usr1_handler);
        if (procinfo_ptrace_call(MINIOS_LAB_FS_SECCOMP_PTRACE_TRACEME, 0, 0, 0) != 0) {
            _exit(1);
        }
        if (raise(SIGSTOP) != 0) {
            _exit(2);
        }
        while (!g_lab_ptrace_usr1_seen) {
            pause();
        }
        _exit(MINIOS_LAB_FS_PTRACE_DETACH_SIGNAL_EXIT_CODE);
    }
    if (!procinfo_wait_stopped(detached, SIGSTOP, status)) {
        return 6;
    }
    if (procinfo_ptrace_call(MINIOS_LAB_FS_PTRACE_DETACH_REQUEST, detached, 0, SIGUSR1) != 0) {
        return 7;
    }
    if (!procinfo_wait_exited(detached, MINIOS_LAB_FS_PTRACE_DETACH_SIGNAL_EXIT_CODE, status)) {
        return 8;
    }
    return 0;
}

int32_t procinfo_ptrace_attach_scenario() {
    g_lab_ptrace_attach_flag = 0;
    const auto child = fork();
    if (child < 0) {
        return 1;
    }
    if (!child) {
        while (!g_lab_ptrace_attach_flag) {
        }
        _exit(MINIOS_LAB_FS_PTRACE_ATTACH_EXIT_CODE);
    }
    if (procinfo_ptrace_call(MINIOS_LAB_FS_PTRACE_ATTACH_REQUEST, child, 0, 0) != 0) {
        return 2;
    }
    int32_t status = 0;
    if (!procinfo_wait_stopped(child, SIGSTOP, status)) {
        return 3;
    }
    if ((static_cast<uint32_t>(status) >> 16) != 0) {
        return 4;
    }
    siginfo_t attach_info{};
    if (!procinfo_ptrace_get_siginfo(child, attach_info)) {
        return 9;
    }
    if (attach_info.si_signo != SIGSTOP || attach_info.si_code != SI_KERNEL) {
        return 9;
    }
    if (attach_info.si_pid != 0 || attach_info.si_uid != 0) {
        return 9;
    }
    errno = 0;
    if (procinfo_ptrace_call(MINIOS_LAB_FS_PTRACE_LISTEN_REQUEST, child, 0, 0) != -1 || errno != EIO) {
        return 10;
    }
    errno = 0;
    if (procinfo_ptrace_call(MINIOS_LAB_FS_PTRACE_INTERRUPT_REQUEST, child, 0, 0) != -1 || errno != EIO) {
        return 5;
    }
    if (procinfo_ptrace_call(MINIOS_LAB_FS_PTRACE_POKEDATA_REQUEST, child,
                             reinterpret_cast<uint64_t>(&g_lab_ptrace_attach_flag), 1) != 0) {
        return 6;
    }
    if (procinfo_ptrace_call(MINIOS_LAB_FS_PTRACE_DETACH_REQUEST, child, 0, 0) != 0) {
        return 7;
    }
    if (!procinfo_wait_exited(child, MINIOS_LAB_FS_PTRACE_ATTACH_EXIT_CODE, status)) {
        return 8;
    }
    return 0;
}

int32_t procinfo_ptrace_seize_scenario() {
    g_lab_ptrace_seize_flag = 0;
    const auto child = fork();
    if (child < 0) {
        return 1;
    }
    if (!child) {
        while (!g_lab_ptrace_seize_flag) {
        }
        _exit(MINIOS_LAB_FS_PTRACE_SEIZE_EXIT_CODE);
    }
    if (procinfo_ptrace_call(MINIOS_LAB_FS_PTRACE_SEIZE_REQUEST, child, 0, MINIOS_LAB_FS_PTRACE_O_TRACESYSGOOD) != 0) {
        return 2;
    }
    if (procinfo_ptrace_call(MINIOS_LAB_FS_PTRACE_INTERRUPT_REQUEST, child, 0, 0) != 0) {
        return 3;
    }
    int32_t status = 0;
    if (!procinfo_wait_stopped(child, SIGTRAP, status)) {
        return 4;
    }
    if ((static_cast<uint32_t>(status) >> 16) != MINIOS_LAB_FS_PTRACE_EVENT_STOP) {
        return 5;
    }
    siginfo_t stop_info{};
    if (!procinfo_ptrace_get_siginfo(child, stop_info)) {
        return 9;
    }
    const auto stop_code =
        static_cast<int32_t>((MINIOS_LAB_FS_PTRACE_EVENT_STOP << 8) | static_cast<uint32_t>(SIGTRAP));
    if (stop_info.si_signo != SIGTRAP || stop_info.si_code != stop_code) {
        return 9;
    }
    if (stop_info.si_pid != child || stop_info.si_uid != static_cast<uint32_t>(getuid())) {
        return 9;
    }
    if (procinfo_ptrace_call(MINIOS_LAB_FS_PTRACE_LISTEN_REQUEST, child, 0, 0) != 0) {
        return 10;
    }
    int32_t listen_status = 0;
    if (waitpid(child, &listen_status, WNOHANG) != 0) {
        return 11;
    }
    errno = 0;
    if (procinfo_ptrace_call(MINIOS_LAB_FS_PTRACE_LISTEN_REQUEST, child, 0, 0) != -1 || errno != ESRCH) {
        return 12;
    }
    if (procinfo_ptrace_call(MINIOS_LAB_FS_PTRACE_INTERRUPT_REQUEST, child, 0, 0) != 0) {
        return 13;
    }
    if (!procinfo_wait_stopped(child, SIGTRAP, status)) {
        return 14;
    }
    if ((static_cast<uint32_t>(status) >> 16) != MINIOS_LAB_FS_PTRACE_EVENT_STOP) {
        return 15;
    }
    if (procinfo_ptrace_call(MINIOS_LAB_FS_PTRACE_POKEDATA_REQUEST, child,
                             reinterpret_cast<uint64_t>(&g_lab_ptrace_seize_flag), 1) != 0) {
        return 6;
    }
    if (procinfo_ptrace_call(MINIOS_LAB_FS_PTRACE_DETACH_REQUEST, child, 0, 0) != 0) {
        return 7;
    }
    if (!procinfo_wait_exited(child, MINIOS_LAB_FS_PTRACE_SEIZE_EXIT_CODE, status)) {
        return 8;
    }
    return 0;
}

int32_t procinfo_ptrace_syscall_scenario() {
    const auto child = fork();
    if (child < 0) {
        return 1;
    }
    if (!child) {
        if (procinfo_ptrace_call(MINIOS_LAB_FS_SECCOMP_PTRACE_TRACEME, 0, 0, 0) != 0) {
            _exit(1);
        }
        if (raise(SIGSTOP) != 0) {
            _exit(2);
        }
        (void)lab_riscv_ptrace_getpid();
        _exit(0);
    }
    int32_t status = 0;
    if (!procinfo_wait_stopped(child, SIGSTOP, status)) {
        return 2;
    }
    if (procinfo_ptrace_call(MINIOS_LAB_FS_SECCOMP_PTRACE_SETOPTIONS, child, 0, MINIOS_LAB_FS_PTRACE_O_TRACESYSGOOD) !=
        0) {
        return 3;
    }
    if (procinfo_ptrace_call(MINIOS_LAB_FS_PTRACE_SYSCALL_REQUEST, child, 0, 0) != 0) {
        return 4;
    }
    bool saw_entry = false;
    bool saw_exit = false;
    bool siginfo_checked = false;
    bool finished = false;
    for (uint32_t stop = 0; stop < MINIOS_LAB_FS_PTRACE_MAX_SYSCALL_STOPS; ++stop) {
        status = 0;
        if (waitpid(child, &status, 0) != child) {
            return 5;
        }
        if (!WIFSTOPPED(status)) {
            if (!WIFEXITED(status) || WEXITSTATUS(status) != 0) {
                return 6;
            }
            finished = true;
            break;
        }
        if (WSTOPSIG(status) != static_cast<int32_t>(MINIOS_LAB_FS_PTRACE_SYSCALL_STOP_SIGNAL)) {
            return 7;
        }
        if (!siginfo_checked) {
            siginfo_t stop_info{};
            if (!procinfo_ptrace_get_siginfo(child, stop_info)) {
                return 15;
            }
            if (stop_info.si_signo != SIGTRAP ||
                stop_info.si_code != static_cast<int32_t>(MINIOS_LAB_FS_PTRACE_SYSCALL_STOP_SIGNAL)) {
                return 15;
            }
            if (stop_info.si_pid != child || stop_info.si_uid != static_cast<uint32_t>(getuid())) {
                return 15;
            }
            siginfo_checked = true;
        }
        uint64_t regs[32]{};
        if (!procinfo_ptrace_get_regs(child, regs)) {
            return 8;
        }
        if (!saw_entry) {
            if (regs[MINIOS_LAB_FS_SECCOMP_PTRACE_NUMBER_REGISTER] == MINIOS_LAB_FS_SECCOMP_SYSCALL_GETPID) {
                LabPtraceSyscallInfo entry_info{};
                if (procinfo_ptrace_get_syscall_info(child, MINIOS_LAB_FS_PTRACE_SYSCALL_INFO_BYTES, entry_info) !=
                    MINIOS_LAB_FS_PTRACE_SYSCALL_INFO_ENTRY_BYTES) {
                    return 16;
                }
                if (entry_info.op != MINIOS_LAB_FS_PTRACE_SYSCALL_INFO_ENTRY ||
                    entry_info.arch != MINIOS_LAB_FS_SECCOMP_AUDIT_ARCH_RISCV64) {
                    return 17;
                }
                if (entry_info.entry.nr != MINIOS_LAB_FS_SECCOMP_SYSCALL_GETPID) {
                    return 17;
                }
                if (entry_info.instruction_pointer != regs[0] || entry_info.stack_pointer != regs[2]) {
                    return 18;
                }
                if (entry_info.entry.args[0] != MINIOS_LAB_FS_PTRACE_SYSCALL_INFO_ARG0) {
                    return 19;
                }
                if (entry_info.entry.args[1] != MINIOS_LAB_FS_PTRACE_SYSCALL_INFO_ARG1) {
                    return 19;
                }
                if (entry_info.entry.args[2] != MINIOS_LAB_FS_PTRACE_SYSCALL_INFO_ARG2) {
                    return 19;
                }
                if (entry_info.entry.args[3] != MINIOS_LAB_FS_PTRACE_SYSCALL_INFO_ARG3) {
                    return 19;
                }
                if (entry_info.entry.args[4] != MINIOS_LAB_FS_PTRACE_SYSCALL_INFO_ARG4) {
                    return 19;
                }
                if (entry_info.entry.args[5] != MINIOS_LAB_FS_PTRACE_SYSCALL_INFO_ARG5) {
                    return 19;
                }
                LabPtraceSyscallInfo zero_info{};
                memset(&zero_info, MINIOS_LAB_FS_PTRACE_SYSCALL_INFO_SENTINEL, sizeof(zero_info));
                if (procinfo_ptrace_call(MINIOS_LAB_FS_PTRACE_GET_SYSCALL_INFO_REQUEST, child, 0,
                                         reinterpret_cast<uint64_t>(&zero_info)) !=
                    MINIOS_LAB_FS_PTRACE_SYSCALL_INFO_ENTRY_BYTES) {
                    return 20;
                }
                if (reinterpret_cast<uint8_t*>(&zero_info)[0] != MINIOS_LAB_FS_PTRACE_SYSCALL_INFO_SENTINEL) {
                    return 20;
                }
                saw_entry = true;
                regs[MINIOS_LAB_FS_SECCOMP_PTRACE_NUMBER_REGISTER] = MINIOS_LAB_FS_SECCOMP_SYSCALL_GETPPID;
                if (!procinfo_ptrace_set_regs(child, regs)) {
                    return 9;
                }
                if (procinfo_ptrace_call(MINIOS_LAB_FS_PTRACE_SYSCALL_REQUEST, child, 0, 0) != 0) {
                    return 10;
                }
                continue;
            }
        } else if (!saw_exit) {
            if (regs[MINIOS_LAB_FS_SECCOMP_PTRACE_NUMBER_REGISTER] == MINIOS_LAB_FS_SECCOMP_SYSCALL_GETPPID) {
                LabPtraceSyscallInfo exit_info{};
                if (procinfo_ptrace_get_syscall_info(child, MINIOS_LAB_FS_PTRACE_SYSCALL_INFO_BYTES, exit_info) !=
                    MINIOS_LAB_FS_PTRACE_SYSCALL_INFO_EXIT_BYTES) {
                    return 21;
                }
                if (exit_info.op != MINIOS_LAB_FS_PTRACE_SYSCALL_INFO_EXIT ||
                    exit_info.arch != MINIOS_LAB_FS_SECCOMP_AUDIT_ARCH_RISCV64) {
                    return 22;
                }
                if (exit_info.exit.rval != getpid() || exit_info.exit.is_error != 0) {
                    return 22;
                }
                if (exit_info.instruction_pointer != regs[0] || exit_info.stack_pointer != regs[2]) {
                    return 23;
                }
                saw_exit = true;
                if (regs[MINIOS_LAB_FS_SECCOMP_PTRACE_RETURN_REGISTER] != static_cast<uint64_t>(getpid())) {
                    return 11;
                }
                if (procinfo_ptrace_call(MINIOS_LAB_FS_SECCOMP_PTRACE_CONT, child, 0, 0) != 0) {
                    return 12;
                }
                continue;
            }
        }
        if (procinfo_ptrace_call(MINIOS_LAB_FS_PTRACE_SYSCALL_REQUEST, child, 0, 0) != 0) {
            return 13;
        }
    }
    if (!finished) {
        return 14;
    }
    if (!saw_entry) {
        return 14;
    }
    if (!saw_exit) {
        return 14;
    }
    return 0;
}

int32_t procinfo_ptrace_siginfo_scenario() {
    const auto child = fork();
    if (child < 0) {
        return 1;
    }
    if (!child) {
        g_lab_ptrace_siginfo_seen = 0;
        struct sigaction action{};
        action.sa_sigaction = lab_ptrace_siginfo_handler;
        action.sa_flags = SA_SIGINFO;
        sigemptyset(&action.sa_mask);
        if (sigaction(SIGUSR1, &action, nullptr) != 0) {
            _exit(1);
        }
        if (procinfo_ptrace_call(MINIOS_LAB_FS_SECCOMP_PTRACE_TRACEME, 0, 0, 0) != 0) {
            _exit(2);
        }
        if (kill(getpid(), SIGUSR1) != 0) {
            _exit(3);
        }
        _exit(g_lab_ptrace_siginfo_seen ? 0 : 4);
    }
    int32_t status = 0;
    if (!procinfo_wait_stopped(child, SIGUSR1, status)) {
        return 2;
    }
    siginfo_t info{};
    if (!procinfo_ptrace_get_siginfo(child, info)) {
        return 3;
    }
    if (info.si_signo != SIGUSR1 || info.si_code != SI_USER) {
        return 4;
    }
    if (info.si_pid != child || info.si_uid != static_cast<uint32_t>(getuid())) {
        return 4;
    }
    errno = 0;
    if (procinfo_ptrace_call(MINIOS_LAB_FS_PTRACE_GETSIGINFO_REQUEST, child, 0, 1) != -1 || errno != EFAULT) {
        return 5;
    }
    info.si_code = SI_QUEUE;
    info.si_errno = MINIOS_LAB_FS_PTRACE_SIGINFO_ERRNO;
    info.si_pid = MINIOS_LAB_FS_PTRACE_SIGINFO_FAKE_PID;
    info.si_uid = MINIOS_LAB_FS_PTRACE_SIGINFO_FAKE_UID;
    info.si_value.sival_ptr = reinterpret_cast<void*>(MINIOS_LAB_FS_PTRACE_SIGINFO_VALUE);
    if (!procinfo_ptrace_set_siginfo(child, info)) {
        return 6;
    }
    siginfo_t readback{};
    if (!procinfo_ptrace_get_siginfo(child, readback)) {
        return 7;
    }
    if (readback.si_signo != SIGUSR1 || readback.si_code != SI_QUEUE) {
        return 8;
    }
    if (readback.si_errno != MINIOS_LAB_FS_PTRACE_SIGINFO_ERRNO) {
        return 8;
    }
    if (readback.si_pid != MINIOS_LAB_FS_PTRACE_SIGINFO_FAKE_PID) {
        return 8;
    }
    if (readback.si_uid != static_cast<uint32_t>(MINIOS_LAB_FS_PTRACE_SIGINFO_FAKE_UID)) {
        return 8;
    }
    if (reinterpret_cast<uint64_t>(readback.si_value.sival_ptr) != MINIOS_LAB_FS_PTRACE_SIGINFO_VALUE) {
        return 8;
    }
    errno = 0;
    if (procinfo_ptrace_call(MINIOS_LAB_FS_PTRACE_SETSIGINFO_REQUEST, child, 0, 1) != -1 || errno != EFAULT) {
        return 9;
    }
    if (!procinfo_ptrace_get_siginfo(child, readback)) {
        return 10;
    }
    if (readback.si_code != SI_QUEUE || readback.si_pid != MINIOS_LAB_FS_PTRACE_SIGINFO_FAKE_PID) {
        return 10;
    }
    if (procinfo_ptrace_call(MINIOS_LAB_FS_SECCOMP_PTRACE_CONT, child, 0, SIGUSR1) != 0) {
        return 11;
    }
    if (!waited_child_ok(child)) {
        return 12;
    }
    const auto fault_child = fork();
    if (fault_child < 0) {
        return 13;
    }
    if (!fault_child) {
        g_lab_ptrace_fault_siginfo_seen = 0;
        struct sigaction action{};
        action.sa_sigaction = lab_ptrace_fault_siginfo_handler;
        action.sa_flags = SA_SIGINFO;
        sigemptyset(&action.sa_mask);
        if (sigaction(SIGSEGV, &action, nullptr) != 0) {
            _exit(1);
        }
        if (procinfo_ptrace_call(MINIOS_LAB_FS_SECCOMP_PTRACE_TRACEME, 0, 0, 0) != 0) {
            _exit(2);
        }
        *reinterpret_cast<volatile int32_t*>(0) = 1;
        _exit(3);
    }
    if (!procinfo_wait_stopped(fault_child, SIGSEGV, status)) {
        return 14;
    }
    siginfo_t fault_info{};
    if (!procinfo_ptrace_get_siginfo(fault_child, fault_info)) {
        return 15;
    }
    if (fault_info.si_signo != SIGSEGV || fault_info.si_code != SEGV_MAPERR) {
        return 16;
    }
    if (fault_info.si_addr != nullptr) {
        return 16;
    }
    fault_info.si_errno = MINIOS_LAB_FS_PTRACE_SIGINFO_ERRNO;
    if (!procinfo_ptrace_set_siginfo(fault_child, fault_info)) {
        return 17;
    }
    if (procinfo_ptrace_call(MINIOS_LAB_FS_SECCOMP_PTRACE_CONT, fault_child, 0, SIGSEGV) != 0) {
        return 18;
    }
    if (!waited_child_ok(fault_child)) {
        return 19;
    }
    return 0;
}

int32_t procinfo_ptrace_sigmask_scenario() {
    const auto child = fork();
    if (child < 0) {
        return 1;
    }
    if (!child) {
        if (procinfo_ptrace_call(MINIOS_LAB_FS_SECCOMP_PTRACE_TRACEME, 0, 0, 0) != 0) {
            _exit(1);
        }
        sigset_t empty{};
        sigemptyset(&empty);
        if (sigprocmask(SIG_SETMASK, &empty, nullptr) != 0) {
            _exit(2);
        }
        sigset_t blocked{};
        sigemptyset(&blocked);
        sigaddset(&blocked, SIGUSR1);
        sigaddset(&blocked, SIGUSR2);
        if (sigprocmask(SIG_BLOCK, &blocked, nullptr) != 0) {
            _exit(2);
        }
        union sigval value{};
        value.sival_ptr = reinterpret_cast<void*>(MINIOS_LAB_FS_PTRACE_PEEK_VALUE);
        if (sigqueue(getpid(), SIGUSR2, value) != 0) {
            _exit(3);
        }
        if (syscall(SYS_tgkill, getpid(), syscall(SYS_gettid), SIGUSR1) != 0) {
            _exit(4);
        }
        if (syscall(SYS_tgkill, getpid(), syscall(SYS_gettid), SIGSTOP) != 0) {
            _exit(5);
        }
        _exit(0);
    }
    int32_t status = 0;
    if (!procinfo_wait_stopped(child, SIGSTOP, status)) {
        return 2;
    }
    LabPtracePeeksiginfoArgs arguments{};
    siginfo_t infos[4]{};
    arguments.off = 0;
    arguments.flags = MINIOS_LAB_FS_PTRACE_PEEKSIGINFO_SHARED;
    arguments.nr = 4;
    const auto shared_count =
        procinfo_ptrace_call(MINIOS_LAB_FS_PTRACE_PEEKSIGINFO_REQUEST, child, reinterpret_cast<uint64_t>(&arguments),
                             reinterpret_cast<uint64_t>(infos));
    if (shared_count != 1) {
        return 3;
    }
    if (infos[0].si_signo != SIGUSR2 || infos[0].si_code != SI_QUEUE) {
        return 4;
    }
    if (infos[0].si_pid != child || infos[0].si_uid != static_cast<uint32_t>(getuid())) {
        return 4;
    }
    if (reinterpret_cast<uint64_t>(infos[0].si_value.sival_ptr) != MINIOS_LAB_FS_PTRACE_PEEK_VALUE) {
        return 4;
    }
    arguments.off = 1;
    if (procinfo_ptrace_call(MINIOS_LAB_FS_PTRACE_PEEKSIGINFO_REQUEST, child, reinterpret_cast<uint64_t>(&arguments),
                             reinterpret_cast<uint64_t>(infos)) != 0) {
        return 5;
    }
    arguments.off = 0;
    arguments.flags = 0;
    arguments.nr = 4;
    const auto thread_count =
        procinfo_ptrace_call(MINIOS_LAB_FS_PTRACE_PEEKSIGINFO_REQUEST, child, reinterpret_cast<uint64_t>(&arguments),
                             reinterpret_cast<uint64_t>(infos));
    if (thread_count != 1) {
        return 6;
    }
    if (infos[0].si_signo != SIGUSR1 || infos[0].si_code != SI_TKILL) {
        return 7;
    }
    if (infos[0].si_pid != child || infos[0].si_uid != static_cast<uint32_t>(getuid())) {
        return 7;
    }
    arguments.flags = 2;
    errno = 0;
    if (procinfo_ptrace_call(MINIOS_LAB_FS_PTRACE_PEEKSIGINFO_REQUEST, child, reinterpret_cast<uint64_t>(&arguments),
                             reinterpret_cast<uint64_t>(infos)) != -1 ||
        errno != EINVAL) {
        return 8;
    }
    arguments.flags = 0;
    arguments.nr = -1;
    errno = 0;
    if (procinfo_ptrace_call(MINIOS_LAB_FS_PTRACE_PEEKSIGINFO_REQUEST, child, reinterpret_cast<uint64_t>(&arguments),
                             reinterpret_cast<uint64_t>(infos)) != -1 ||
        errno != EINVAL) {
        return 9;
    }
    arguments.nr = 4;
    errno = 0;
    if (procinfo_ptrace_call(MINIOS_LAB_FS_PTRACE_PEEKSIGINFO_REQUEST, child, 1, reinterpret_cast<uint64_t>(infos)) !=
            -1 ||
        errno != EFAULT) {
        return 10;
    }
    arguments.flags = MINIOS_LAB_FS_PTRACE_PEEKSIGINFO_SHARED;
    arguments.nr = 1;
    errno = 0;
    if (procinfo_ptrace_call(MINIOS_LAB_FS_PTRACE_PEEKSIGINFO_REQUEST, child, reinterpret_cast<uint64_t>(&arguments),
                             1) != -1 ||
        errno != EFAULT) {
        return 11;
    }
    arguments.nr = 0;
    if (procinfo_ptrace_call(MINIOS_LAB_FS_PTRACE_PEEKSIGINFO_REQUEST, child, reinterpret_cast<uint64_t>(&arguments),
                             reinterpret_cast<uint64_t>(infos)) != 0) {
        return 12;
    }
    uint64_t mask = 0;
    if (procinfo_ptrace_call(MINIOS_LAB_FS_PTRACE_GETSIGMASK_REQUEST, child, MINIOS_LAB_FS_PTRACE_SIGSET_BYTES,
                             reinterpret_cast<uint64_t>(&mask)) != 0) {
        return 13;
    }
    if (mask != (MINIOS_LAB_FS_PTRACE_SIGSET_USR1 | MINIOS_LAB_FS_PTRACE_SIGSET_USR2)) {
        return 14;
    }
    errno = 0;
    if (procinfo_ptrace_call(MINIOS_LAB_FS_PTRACE_GETSIGMASK_REQUEST, child, MINIOS_LAB_FS_PTRACE_SIGSET_WRONG_BYTES,
                             reinterpret_cast<uint64_t>(&mask)) != -1 ||
        errno != EINVAL) {
        return 15;
    }
    errno = 0;
    if (procinfo_ptrace_call(MINIOS_LAB_FS_PTRACE_GETSIGMASK_REQUEST, child, MINIOS_LAB_FS_PTRACE_SIGSET_BYTES, 1) !=
            -1 ||
        errno != EFAULT) {
        return 16;
    }
    errno = 0;
    if (procinfo_ptrace_call(MINIOS_LAB_FS_PTRACE_SETSIGMASK_REQUEST, child, MINIOS_LAB_FS_PTRACE_SIGSET_WRONG_BYTES,
                             reinterpret_cast<uint64_t>(&mask)) != -1 ||
        errno != EINVAL) {
        return 17;
    }
    errno = 0;
    if (procinfo_ptrace_call(MINIOS_LAB_FS_PTRACE_SETSIGMASK_REQUEST, child, MINIOS_LAB_FS_PTRACE_SIGSET_BYTES, 1) !=
            -1 ||
        errno != EFAULT) {
        return 18;
    }
    uint64_t changed =
        MINIOS_LAB_FS_PTRACE_SIGSET_USR1 | MINIOS_LAB_FS_PTRACE_SIGSET_KILL | MINIOS_LAB_FS_PTRACE_SIGSET_STOP;
    if (procinfo_ptrace_call(MINIOS_LAB_FS_PTRACE_SETSIGMASK_REQUEST, child, MINIOS_LAB_FS_PTRACE_SIGSET_BYTES,
                             reinterpret_cast<uint64_t>(&changed)) != 0) {
        return 19;
    }
    mask = 0;
    if (procinfo_ptrace_call(MINIOS_LAB_FS_PTRACE_GETSIGMASK_REQUEST, child, MINIOS_LAB_FS_PTRACE_SIGSET_BYTES,
                             reinterpret_cast<uint64_t>(&mask)) != 0) {
        return 20;
    }
    if (mask != MINIOS_LAB_FS_PTRACE_SIGSET_USR1) {
        return 21;
    }
    changed = MINIOS_LAB_FS_PTRACE_SIGSET_USR1 | MINIOS_LAB_FS_PTRACE_SIGSET_USR2;
    if (procinfo_ptrace_call(MINIOS_LAB_FS_PTRACE_SETSIGMASK_REQUEST, child, MINIOS_LAB_FS_PTRACE_SIGSET_BYTES,
                             reinterpret_cast<uint64_t>(&changed)) != 0) {
        return 22;
    }
    mask = 0;
    if (procinfo_ptrace_call(MINIOS_LAB_FS_PTRACE_GETSIGMASK_REQUEST, child, MINIOS_LAB_FS_PTRACE_SIGSET_BYTES,
                             reinterpret_cast<uint64_t>(&mask)) != 0) {
        return 23;
    }
    if (mask != changed) {
        return 24;
    }
    if (procinfo_ptrace_call(MINIOS_LAB_FS_SECCOMP_PTRACE_CONT, child, 0, 0) != 0) {
        return 25;
    }
    if (!waited_child_ok(child)) {
        return 26;
    }
    return 0;
}

int32_t procinfo_ptrace_seccomp_filter_scenario() {
    if (!running_minios()) {
        return 0;
    }
    const auto child = fork();
    if (child < 0) {
        return 1;
    }
    if (!child) {
        if (prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0) {
            _exit(1);
        }
        if (procinfo_ptrace_call(MINIOS_LAB_FS_SECCOMP_PTRACE_TRACEME, 0, 0, 0) != 0) {
            _exit(2);
        }
        LabSockFilter log_filter[] = {{MINIOS_LAB_FS_SECCOMP_RET_K, 0, 0, MINIOS_LAB_FS_SECCOMP_RET_ALLOW}};
        auto log_program = make_sock_fprog(log_filter, 1);
        if (syscall(MINIOS_LAB_FS_SECCOMP_SYSCALL_NUMBER, MINIOS_LAB_FS_SECCOMP_OP_FILTER,
                    MINIOS_LAB_FS_SECCOMP_FILTER_FLAG_LOG, &log_program) != 0) {
            _exit(3);
        }
        LabSockFilter plain_filter[] = {
            {MINIOS_LAB_FS_SECCOMP_LD_W_ABS, 0, 0, MINIOS_LAB_FS_SECCOMP_NR_DATA_OFFSET},
            {MINIOS_LAB_FS_SECCOMP_RET_K, 0, 0, MINIOS_LAB_FS_SECCOMP_RET_ALLOW},
        };
        auto plain_program = make_sock_fprog(plain_filter, 2);
        if (syscall(MINIOS_LAB_FS_SECCOMP_SYSCALL_NUMBER, MINIOS_LAB_FS_SECCOMP_OP_FILTER, 0, &plain_program) != 0) {
            _exit(4);
        }
        if (raise(SIGSTOP) != 0) {
            _exit(5);
        }
        _exit(0);
    }
    int32_t status = 0;
    if (!procinfo_wait_stopped(child, SIGSTOP, status)) {
        return 2;
    }
    LabPtraceSeccompMetadata metadata{};
    metadata.filter_off = 0;
    metadata.flags = 0;
    const auto metadata_bytes = static_cast<uint32_t>(sizeof(metadata));
    if (procinfo_ptrace_call(MINIOS_LAB_FS_PTRACE_SECCOMP_GET_METADATA_REQUEST, child, metadata_bytes,
                             reinterpret_cast<uint64_t>(&metadata)) != metadata_bytes) {
        return 3;
    }
    if (metadata.filter_off != 0 || metadata.flags != 0) {
        return 4;
    }
    metadata.filter_off = 1;
    metadata.flags = 0;
    if (procinfo_ptrace_call(MINIOS_LAB_FS_PTRACE_SECCOMP_GET_METADATA_REQUEST, child, metadata_bytes,
                             reinterpret_cast<uint64_t>(&metadata)) != metadata_bytes) {
        return 5;
    }
    if (metadata.filter_off != 1 || metadata.flags != MINIOS_LAB_FS_SECCOMP_FILTER_FLAG_LOG) {
        return 6;
    }
    metadata.filter_off = 2;
    errno = 0;
    if (procinfo_ptrace_call(MINIOS_LAB_FS_PTRACE_SECCOMP_GET_METADATA_REQUEST, child, metadata_bytes,
                             reinterpret_cast<uint64_t>(&metadata)) != -1 ||
        errno != ENOENT) {
        return 7;
    }
    metadata.filter_off = 1;
    metadata.flags = MINIOS_LAB_FS_PTRACE_SECCOMP_METADATA_SENTINEL;
    if (procinfo_ptrace_call(MINIOS_LAB_FS_PTRACE_SECCOMP_GET_METADATA_REQUEST, child, sizeof(uint64_t),
                             reinterpret_cast<uint64_t>(&metadata)) != static_cast<long>(sizeof(uint64_t))) {
        return 8;
    }
    if (metadata.filter_off != 1 || metadata.flags != MINIOS_LAB_FS_PTRACE_SECCOMP_METADATA_SENTINEL) {
        return 9;
    }
    errno = 0;
    if (procinfo_ptrace_call(MINIOS_LAB_FS_PTRACE_SECCOMP_GET_METADATA_REQUEST, child, 4,
                             reinterpret_cast<uint64_t>(&metadata)) != -1 ||
        errno != EINVAL) {
        return 10;
    }
    errno = 0;
    if (procinfo_ptrace_call(MINIOS_LAB_FS_PTRACE_SECCOMP_GET_METADATA_REQUEST, child, metadata_bytes, 1) != -1 ||
        errno != EFAULT) {
        return 11;
    }
    LabSockFilter readback[4]{};
    if (procinfo_ptrace_call(MINIOS_LAB_FS_PTRACE_SECCOMP_GET_FILTER_REQUEST, child, 0, 0) != 2) {
        return 12;
    }
    if (procinfo_ptrace_call(MINIOS_LAB_FS_PTRACE_SECCOMP_GET_FILTER_REQUEST, child, 0,
                             reinterpret_cast<uint64_t>(readback)) != 2) {
        return 13;
    }
    if (readback[0].code != MINIOS_LAB_FS_SECCOMP_LD_W_ABS) {
        return 14;
    }
    if (readback[0].k != MINIOS_LAB_FS_SECCOMP_NR_DATA_OFFSET) {
        return 14;
    }
    if (readback[1].code != MINIOS_LAB_FS_SECCOMP_RET_K) {
        return 14;
    }
    if (readback[1].k != MINIOS_LAB_FS_SECCOMP_RET_ALLOW) {
        return 14;
    }
    memset(readback, 0, sizeof(readback));
    if (procinfo_ptrace_call(MINIOS_LAB_FS_PTRACE_SECCOMP_GET_FILTER_REQUEST, child, 1,
                             reinterpret_cast<uint64_t>(readback)) != 1) {
        return 15;
    }
    if (readback[0].code != MINIOS_LAB_FS_SECCOMP_RET_K || readback[0].k != MINIOS_LAB_FS_SECCOMP_RET_ALLOW) {
        return 16;
    }
    errno = 0;
    if (procinfo_ptrace_call(MINIOS_LAB_FS_PTRACE_SECCOMP_GET_FILTER_REQUEST, child, 2,
                             reinterpret_cast<uint64_t>(readback)) != -1 ||
        errno != ENOENT) {
        return 17;
    }
    errno = 0;
    if (procinfo_ptrace_call(MINIOS_LAB_FS_PTRACE_SECCOMP_GET_FILTER_REQUEST, child, 0, 1) != -1 || errno != EFAULT) {
        return 18;
    }
    const auto plain = fork();
    if (plain < 0) {
        return 19;
    }
    if (!plain) {
        if (procinfo_ptrace_call(MINIOS_LAB_FS_SECCOMP_PTRACE_TRACEME, 0, 0, 0) != 0) {
            _exit(1);
        }
        if (raise(SIGSTOP) != 0) {
            _exit(2);
        }
        _exit(0);
    }
    if (!procinfo_wait_stopped(plain, SIGSTOP, status)) {
        return 20;
    }
    errno = 0;
    if (procinfo_ptrace_call(MINIOS_LAB_FS_PTRACE_SECCOMP_GET_FILTER_REQUEST, plain, 0,
                             reinterpret_cast<uint64_t>(readback)) != -1 ||
        errno != EINVAL) {
        return 21;
    }
    metadata.filter_off = 0;
    errno = 0;
    if (procinfo_ptrace_call(MINIOS_LAB_FS_PTRACE_SECCOMP_GET_METADATA_REQUEST, plain, metadata_bytes,
                             reinterpret_cast<uint64_t>(&metadata)) != -1 ||
        errno != EINVAL) {
        return 22;
    }
    if (procinfo_ptrace_call(MINIOS_LAB_FS_PTRACE_KILL_REQUEST, child, 0, 0) != 0) {
        return 23;
    }
    status = 0;
    if (waitpid(child, &status, 0) != child) {
        return 24;
    }
    if (!WIFSIGNALED(status) || WTERMSIG(status) != SIGKILL) {
        return 24;
    }
    if (procinfo_ptrace_call(MINIOS_LAB_FS_PTRACE_KILL_REQUEST, plain, 0, 0) != 0) {
        return 25;
    }
    status = 0;
    if (waitpid(plain, &status, 0) != plain) {
        return 26;
    }
    if (!WIFSIGNALED(status) || WTERMSIG(status) != SIGKILL) {
        return 26;
    }
    return 0;
}

int32_t procinfo_ptrace_kill_scenario() {
    const auto child = fork();
    if (child < 0) {
        return 1;
    }
    if (!child) {
        if (procinfo_ptrace_call(MINIOS_LAB_FS_SECCOMP_PTRACE_TRACEME, 0, 0, 0) != 0) {
            _exit(1);
        }
        if (raise(SIGSTOP) != 0) {
            _exit(2);
        }
        for (;;) {
            pause();
        }
    }
    int32_t status = 0;
    if (!procinfo_wait_stopped(child, SIGSTOP, status)) {
        return 2;
    }
    if (procinfo_ptrace_call(MINIOS_LAB_FS_PTRACE_KILL_REQUEST, child, 0, 0) != 0) {
        return 3;
    }
    status = 0;
    if (waitpid(child, &status, 0) != child) {
        return 4;
    }
    if (!WIFSIGNALED(status) || WTERMSIG(status) != SIGKILL) {
        return 5;
    }
    return 0;
}

int32_t procinfo_ptrace_singlestep_scenario() {
    const auto child = fork();
    if (child < 0) {
        return 1;
    }
    if (!child) {
        if (procinfo_ptrace_call(MINIOS_LAB_FS_SECCOMP_PTRACE_TRACEME, 0, 0, 0) != 0) {
            _exit(1);
        }
        const auto result = lab_riscv_ptrace_stop_and_step(getpid(), static_cast<int32_t>(syscall(SYS_gettid)));
        _exit(static_cast<int32_t>(result));
    }
    int32_t status = 0;
    if (!procinfo_wait_stopped(child, SIGSTOP, status)) {
        return 2;
    }
    const auto site = reinterpret_cast<uint64_t>(&lab_riscv_ptrace_step_site);
    const auto target = reinterpret_cast<uint64_t>(&lab_riscv_ptrace_branch_target);
    uint64_t regs[32]{};
    if (!procinfo_ptrace_get_regs(child, regs)) {
        return 3;
    }
    if (running_minios()) {
        if (regs[0] != site) {
            return 4;
        }
        const auto step = MINIOS_LAB_FS_PTRACE_SINGLESTEP_NEXT_PC_OFFSET;
        const uint64_t expected_pcs[] = {site + step, site + 2 * step, site + 4 * step, target, target + step};
        const uint64_t expected_a0[] = {MINIOS_LAB_FS_PTRACE_SINGLESTEP_A0_VALUE,
                                        MINIOS_LAB_FS_PTRACE_SINGLESTEP_A0_VALUE,
                                        MINIOS_LAB_FS_PTRACE_SINGLESTEP_A0_VALUE,
                                        MINIOS_LAB_FS_PTRACE_SINGLESTEP_A0_VALUE,
                                        MINIOS_LAB_FS_PTRACE_SINGLESTEP_BRANCH_VALUE};
        const uint64_t expected_a1[] = {0, MINIOS_LAB_FS_PTRACE_SINGLESTEP_A1_VALUE,
                                        MINIOS_LAB_FS_PTRACE_SINGLESTEP_A1_VALUE,
                                        MINIOS_LAB_FS_PTRACE_SINGLESTEP_A1_VALUE,
                                        MINIOS_LAB_FS_PTRACE_SINGLESTEP_A1_VALUE};
        for (size_t i = 0; i < sizeof(expected_pcs) / sizeof(expected_pcs[0]); ++i) {
            if (procinfo_ptrace_call(MINIOS_LAB_FS_PTRACE_SINGLESTEP_REQUEST, child, 0, 0) != 0) {
                return 5;
            }
            if (!procinfo_wait_stopped(child, SIGTRAP, status)) {
                return 6;
            }
            if ((static_cast<uint32_t>(status) >> 16) != 0) {
                return 7;
            }
            uint64_t stepped[32]{};
            if (!procinfo_ptrace_get_regs(child, stepped)) {
                return 8;
            }
            if (stepped[0] != expected_pcs[i]) {
                return 9;
            }
            if (stepped[MINIOS_LAB_FS_SECCOMP_PTRACE_RETURN_REGISTER] != expected_a0[i]) {
                return 10;
            }
            if (i > 0 && stepped[MINIOS_LAB_FS_SECCOMP_PTRACE_RETURN_REGISTER + 1] != expected_a1[i]) {
                return 11;
            }
        }
    } else {
        errno = 0;
        if (procinfo_ptrace_call(MINIOS_LAB_FS_PTRACE_SINGLESTEP_REQUEST, child, 0, 0) != -1 || errno != EIO) {
            return 11;
        }
    }
    if (procinfo_ptrace_call(MINIOS_LAB_FS_SECCOMP_PTRACE_CONT, child, 0, 0) != 0) {
        return 12;
    }
    if (!procinfo_wait_exited(child, MINIOS_LAB_FS_PTRACE_SINGLESTEP_EXIT_CODE, status)) {
        return 13;
    }
    return 0;
}

volatile int32_t g_lab_ptrace_worker_ready = 0;
volatile int32_t g_lab_ptrace_worker_tid = 0;
volatile uint64_t g_lab_ptrace_worker_loop = 1;

void* lab_ptrace_worker(void*) {
    g_lab_ptrace_worker_tid = static_cast<int32_t>(syscall(SYS_gettid));
    g_lab_ptrace_worker_ready = 1;
    while (g_lab_ptrace_worker_loop) {
    }
    return nullptr;
}

int32_t procinfo_ptrace_thread_scenario() {
    g_lab_ptrace_worker_ready = 0;
    g_lab_ptrace_worker_tid = 0;
    g_lab_ptrace_worker_loop = 1;
    int32_t pipefd[2]{};
    if (pipe(pipefd) != 0) {
        return 1;
    }
    const auto child = fork();
    if (child < 0) {
        close(pipefd[0]);
        close(pipefd[1]);
        return 2;
    }
    if (!child) {
        close(pipefd[0]);
        pthread_t worker{};
        if (pthread_create(&worker, nullptr, lab_ptrace_worker, nullptr) != 0) {
            _exit(1);
        }
        while (!g_lab_ptrace_worker_ready) {
        }
        const auto tid = g_lab_ptrace_worker_tid;
        if (write(pipefd[1], &tid, sizeof(tid)) != static_cast<ssize_t>(sizeof(tid))) {
            _exit(2);
        }
        close(pipefd[1]);
        if (pthread_join(worker, nullptr) != 0) {
            _exit(3);
        }
        _exit(MINIOS_LAB_FS_PTRACE_WORKER_EXIT_CODE);
    }
    close(pipefd[1]);
    int32_t tid = 0;
    const auto received = read(pipefd[0], &tid, sizeof(tid));
    close(pipefd[0]);
    if (received != static_cast<ssize_t>(sizeof(tid)) || tid <= 0) {
        kill(child, SIGKILL);
        return 3;
    }
    if (procinfo_ptrace_call(MINIOS_LAB_FS_PTRACE_ATTACH_REQUEST, tid, 0, 0) != 0) {
        kill(child, SIGKILL);
        return 4;
    }
    int32_t status = 0;
    if (!procinfo_wait_stopped(tid, SIGSTOP, status)) {
        kill(child, SIGKILL);
        return 5;
    }
    if (procinfo_ptrace_call(MINIOS_LAB_FS_PTRACE_POKEDATA_REQUEST, tid,
                             reinterpret_cast<uint64_t>(&g_lab_ptrace_worker_loop), 0) != 0) {
        kill(child, SIGKILL);
        return 6;
    }
    if (procinfo_ptrace_call(MINIOS_LAB_FS_SECCOMP_PTRACE_CONT, tid, 0, 0) != 0) {
        kill(child, SIGKILL);
        return 7;
    }
    if (!procinfo_wait_exited(tid, MINIOS_LAB_FS_PTRACE_WORKER_EXIT_CODE, status)) {
        kill(child, SIGKILL);
        return 8;
    }
    if (!procinfo_wait_exited(child, MINIOS_LAB_FS_PTRACE_WORKER_EXIT_CODE, status)) {
        return 9;
    }
    return 0;
}

void* lab_ptrace_clone_event_worker(void*) {
    return nullptr;
}

int32_t procinfo_ptrace_fork_event_scenario() {
    const auto tracee = fork();
    if (tracee < 0) {
        return 1;
    }
    if (!tracee) {
        if (procinfo_ptrace_call(MINIOS_LAB_FS_SECCOMP_PTRACE_TRACEME, 0, 0, 0) != 0) {
            _exit(1);
        }
        if (raise(SIGSTOP) != 0) {
            _exit(2);
        }
        const auto child = fork();
        if (child < 0) {
            _exit(3);
        }
        if (!child) {
            _exit(MINIOS_LAB_FS_PTRACE_EVENT_CHILD_EXIT_CODE);
        }
        int32_t child_status = 0;
        (void)waitpid(child, &child_status, 0);
        _exit(0);
    }
    int32_t status = 0;
    if (!procinfo_wait_stopped(tracee, SIGSTOP, status)) {
        return 2;
    }
    const uint32_t options = MINIOS_LAB_FS_PTRACE_O_TRACEFORK | MINIOS_LAB_FS_PTRACE_O_TRACECLONE |
                             MINIOS_LAB_FS_PTRACE_O_TRACEEXEC | MINIOS_LAB_FS_PTRACE_O_TRACEEXIT;
    if (procinfo_ptrace_call(MINIOS_LAB_FS_SECCOMP_PTRACE_SETOPTIONS, tracee, 0, options) != 0) {
        return 3;
    }
    if (procinfo_ptrace_call(MINIOS_LAB_FS_SECCOMP_PTRACE_CONT, tracee, 0, 0) != 0) {
        return 4;
    }
    pid_t child_pid = -1;
    bool saw_fork = false;
    bool saw_child_initial = false;
    bool saw_child_exit = false;
    bool saw_parent_exit = false;
    bool saw_child_final = false;
    bool saw_parent_final = false;
    for (uint32_t attempt = 0; attempt < MINIOS_LAB_FS_PTRACE_EVENT_MAX_WAITS; ++attempt) {
        if (saw_child_final && saw_parent_final) {
            break;
        }
        status = 0;
        const auto waited = waitpid(-1, &status, 0);
        if (waited <= 0) {
            return 5;
        }
        if (waited == tracee) {
            if (WIFSTOPPED(status)) {
                const auto signal = WSTOPSIG(status);
                const auto event = static_cast<uint32_t>(status) >> 16;
                if (signal == SIGTRAP && event == MINIOS_LAB_FS_PTRACE_EVENT_FORK) {
                    unsigned long message = 0;
                    if (procinfo_ptrace_call(MINIOS_LAB_FS_SECCOMP_PTRACE_GETEVENTMSG, tracee, 0,
                                             reinterpret_cast<uint64_t>(&message)) != 0) {
                        return 6;
                    }
                    if (message == 0 || static_cast<pid_t>(message) == tracee) {
                        return 6;
                    }
                    child_pid = static_cast<pid_t>(message);
                    siginfo_t info{};
                    if (!procinfo_ptrace_get_siginfo(tracee, info)) {
                        return 7;
                    }
                    const auto expected_code =
                        static_cast<int32_t>((MINIOS_LAB_FS_PTRACE_EVENT_FORK << 8) | static_cast<uint32_t>(SIGTRAP));
                    if (info.si_signo != SIGTRAP || info.si_code != expected_code) {
                        return 7;
                    }
                    LabPtraceSyscallInfo syscall_info{};
                    if (procinfo_ptrace_get_syscall_info(tracee, MINIOS_LAB_FS_PTRACE_SYSCALL_INFO_BYTES,
                                                         syscall_info) !=
                            MINIOS_LAB_FS_PTRACE_SYSCALL_INFO_NONE_BYTES ||
                        syscall_info.op != MINIOS_LAB_FS_PTRACE_SYSCALL_INFO_NONE) {
                        return 8;
                    }
                    saw_fork = true;
                } else if (signal == SIGTRAP && event == MINIOS_LAB_FS_PTRACE_EVENT_EXIT) {
                    unsigned long message = 1;
                    if (procinfo_ptrace_call(MINIOS_LAB_FS_SECCOMP_PTRACE_GETEVENTMSG, tracee, 0,
                                             reinterpret_cast<uint64_t>(&message)) != 0 ||
                        message != 0) {
                        return 9;
                    }
                    siginfo_t info{};
                    if (!procinfo_ptrace_get_siginfo(tracee, info)) {
                        return 10;
                    }
                    const auto expected_code =
                        static_cast<int32_t>((MINIOS_LAB_FS_PTRACE_EVENT_EXIT << 8) | static_cast<uint32_t>(SIGTRAP));
                    if (info.si_signo != SIGTRAP || info.si_code != expected_code) {
                        return 10;
                    }
                    saw_parent_exit = true;
                } else if (signal != SIGCHLD) {
                    return 11;
                }
                if (procinfo_ptrace_call(MINIOS_LAB_FS_SECCOMP_PTRACE_CONT, tracee, 0, 0) != 0) {
                    return 12;
                }
            } else if (WIFEXITED(status)) {
                if (WEXITSTATUS(status) != 0) {
                    return 13;
                }
                saw_parent_final = true;
            } else {
                return 14;
            }
            continue;
        }
        if (child_pid < 0) {
            child_pid = waited;
        }
        if (waited != child_pid) {
            return 15;
        }
        if (WIFSTOPPED(status)) {
            const auto signal = WSTOPSIG(status);
            const auto event = static_cast<uint32_t>(status) >> 16;
            if (signal == SIGSTOP && event == 0) {
                unsigned long message = 1;
                if (procinfo_ptrace_call(MINIOS_LAB_FS_SECCOMP_PTRACE_GETEVENTMSG, waited, 0,
                                         reinterpret_cast<uint64_t>(&message)) != 0 ||
                    message != 0) {
                    return 16;
                }
                siginfo_t info{};
                if (!procinfo_ptrace_get_siginfo(waited, info)) {
                    return 17;
                }
                if (info.si_signo != SIGSTOP || info.si_code != 0) {
                    return 17;
                }
                saw_child_initial = true;
            } else if (signal == SIGTRAP && event == MINIOS_LAB_FS_PTRACE_EVENT_EXIT) {
                unsigned long message = 0;
                if (procinfo_ptrace_call(MINIOS_LAB_FS_SECCOMP_PTRACE_GETEVENTMSG, waited, 0,
                                         reinterpret_cast<uint64_t>(&message)) != 0 ||
                    message != MINIOS_LAB_FS_PTRACE_EVENT_CHILD_EXIT_MESSAGE) {
                    return 18;
                }
                siginfo_t info{};
                if (!procinfo_ptrace_get_siginfo(waited, info)) {
                    return 19;
                }
                const auto expected_code =
                    static_cast<int32_t>((MINIOS_LAB_FS_PTRACE_EVENT_EXIT << 8) | static_cast<uint32_t>(SIGTRAP));
                if (info.si_signo != SIGTRAP || info.si_code != expected_code) {
                    return 19;
                }
                saw_child_exit = true;
            } else {
                return 20;
            }
            if (procinfo_ptrace_call(MINIOS_LAB_FS_SECCOMP_PTRACE_CONT, waited, 0, 0) != 0) {
                return 21;
            }
        } else if (WIFEXITED(status)) {
            if (WEXITSTATUS(status) != MINIOS_LAB_FS_PTRACE_EVENT_CHILD_EXIT_CODE) {
                return 22;
            }
            saw_child_final = true;
        } else {
            return 23;
        }
    }
    if (!saw_fork || !saw_child_initial) {
        return 24;
    }
    if (!saw_child_exit || !saw_parent_exit) {
        return 24;
    }
    if (!saw_child_final || !saw_parent_final) {
        return 24;
    }
    return 0;
}

int32_t procinfo_ptrace_clone_event_scenario() {
    const auto tracee = fork();
    if (tracee < 0) {
        return 1;
    }
    if (!tracee) {
        if (procinfo_ptrace_call(MINIOS_LAB_FS_SECCOMP_PTRACE_TRACEME, 0, 0, 0) != 0) {
            _exit(1);
        }
        if (raise(SIGSTOP) != 0) {
            _exit(2);
        }
        pthread_t worker{};
        if (pthread_create(&worker, nullptr, lab_ptrace_clone_event_worker, nullptr) != 0) {
            _exit(3);
        }
        if (pthread_join(worker, nullptr) != 0) {
            _exit(4);
        }
        _exit(0);
    }
    int32_t status = 0;
    if (!procinfo_wait_stopped(tracee, SIGSTOP, status)) {
        return 2;
    }
    const uint32_t options = MINIOS_LAB_FS_PTRACE_O_TRACECLONE | MINIOS_LAB_FS_PTRACE_O_TRACEEXIT;
    if (procinfo_ptrace_call(MINIOS_LAB_FS_SECCOMP_PTRACE_SETOPTIONS, tracee, 0, options) != 0) {
        return 3;
    }
    if (procinfo_ptrace_call(MINIOS_LAB_FS_SECCOMP_PTRACE_CONT, tracee, 0, 0) != 0) {
        return 4;
    }
    pid_t worker_tid = -1;
    bool saw_clone = false;
    bool saw_worker_initial = false;
    bool saw_worker_exit = false;
    bool saw_tracee_exit = false;
    bool saw_worker_final = false;
    bool saw_tracee_final = false;
    for (uint32_t attempt = 0; attempt < MINIOS_LAB_FS_PTRACE_EVENT_MAX_WAITS; ++attempt) {
        if (saw_worker_final && saw_tracee_final) {
            break;
        }
        status = 0;
        const auto waited = waitpid(-1, &status, 0);
        if (waited <= 0) {
            return 5;
        }
        if (waited == tracee) {
            if (WIFSTOPPED(status)) {
                const auto signal = WSTOPSIG(status);
                const auto event = static_cast<uint32_t>(status) >> 16;
                if (signal == SIGTRAP && event == MINIOS_LAB_FS_PTRACE_EVENT_CLONE) {
                    unsigned long message = 0;
                    if (procinfo_ptrace_call(MINIOS_LAB_FS_SECCOMP_PTRACE_GETEVENTMSG, tracee, 0,
                                             reinterpret_cast<uint64_t>(&message)) != 0 ||
                        message == 0) {
                        return 6;
                    }
                    worker_tid = static_cast<pid_t>(message);
                    siginfo_t info{};
                    if (!procinfo_ptrace_get_siginfo(tracee, info)) {
                        return 7;
                    }
                    const auto expected_code =
                        static_cast<int32_t>((MINIOS_LAB_FS_PTRACE_EVENT_CLONE << 8) | static_cast<uint32_t>(SIGTRAP));
                    if (info.si_signo != SIGTRAP || info.si_code != expected_code) {
                        return 7;
                    }
                    saw_clone = true;
                } else if (signal == SIGTRAP && event == MINIOS_LAB_FS_PTRACE_EVENT_EXIT) {
                    unsigned long message = 1;
                    if (procinfo_ptrace_call(MINIOS_LAB_FS_SECCOMP_PTRACE_GETEVENTMSG, tracee, 0,
                                             reinterpret_cast<uint64_t>(&message)) != 0 ||
                        message != 0) {
                        return 8;
                    }
                    saw_tracee_exit = true;
                } else {
                    return 9;
                }
                if (procinfo_ptrace_call(MINIOS_LAB_FS_SECCOMP_PTRACE_CONT, tracee, 0, 0) != 0) {
                    return 10;
                }
            } else if (WIFEXITED(status)) {
                if (WEXITSTATUS(status) != 0) {
                    return 11;
                }
                saw_tracee_final = true;
            } else {
                return 12;
            }
            continue;
        }
        if (worker_tid < 0) {
            worker_tid = waited;
        }
        if (waited != worker_tid) {
            return 13;
        }
        if (WIFSTOPPED(status)) {
            const auto signal = WSTOPSIG(status);
            const auto event = static_cast<uint32_t>(status) >> 16;
            if (signal == SIGSTOP && event == 0) {
                siginfo_t info{};
                if (!procinfo_ptrace_get_siginfo(waited, info)) {
                    return 14;
                }
                if (info.si_signo != SIGSTOP || info.si_code != 0) {
                    return 14;
                }
                saw_worker_initial = true;
            } else if (signal == SIGTRAP && event == MINIOS_LAB_FS_PTRACE_EVENT_EXIT) {
                unsigned long message = 1;
                if (procinfo_ptrace_call(MINIOS_LAB_FS_SECCOMP_PTRACE_GETEVENTMSG, waited, 0,
                                         reinterpret_cast<uint64_t>(&message)) != 0 ||
                    message != 0) {
                    return 15;
                }
                saw_worker_exit = true;
            } else {
                return 16;
            }
            if (procinfo_ptrace_call(MINIOS_LAB_FS_SECCOMP_PTRACE_CONT, waited, 0, 0) != 0) {
                return 17;
            }
        } else if (WIFEXITED(status)) {
            if (WEXITSTATUS(status) != 0) {
                return 18;
            }
            saw_worker_final = true;
        } else {
            return 19;
        }
    }
    if (!saw_clone || !saw_worker_initial) {
        return 20;
    }
    if (!saw_worker_exit || !saw_tracee_exit) {
        return 20;
    }
    if (!saw_worker_final || !saw_tracee_final) {
        return 20;
    }
    return 0;
}

int32_t procinfo_ptrace_exec_event_scenario() {
    const auto tracee = fork();
    if (tracee < 0) {
        return 1;
    }
    if (!tracee) {
        if (procinfo_ptrace_call(MINIOS_LAB_FS_SECCOMP_PTRACE_TRACEME, 0, 0, 0) != 0) {
            _exit(1);
        }
        if (raise(SIGSTOP) != 0) {
            _exit(2);
        }
        const char* const args[] = {"/musl", "ptraceexec", nullptr};
        const char* const environment[] = {"MINIOS_ENV=one", "SECOND=two", nullptr};
        execve("/musl", const_cast<char* const*>(args), const_cast<char* const*>(environment));
        _exit(3);
    }
    int32_t status = 0;
    if (!procinfo_wait_stopped(tracee, SIGSTOP, status)) {
        return 2;
    }
    const uint32_t options = MINIOS_LAB_FS_PTRACE_O_TRACEEXEC | MINIOS_LAB_FS_PTRACE_O_TRACEEXIT;
    if (procinfo_ptrace_call(MINIOS_LAB_FS_SECCOMP_PTRACE_SETOPTIONS, tracee, 0, options) != 0) {
        return 3;
    }
    if (procinfo_ptrace_call(MINIOS_LAB_FS_SECCOMP_PTRACE_CONT, tracee, 0, 0) != 0) {
        return 4;
    }
    bool saw_exec = false;
    bool saw_exit = false;
    bool finished = false;
    for (uint32_t attempt = 0; attempt < MINIOS_LAB_FS_PTRACE_EVENT_MAX_WAITS; ++attempt) {
        status = 0;
        if (waitpid(tracee, &status, 0) != tracee) {
            return 5;
        }
        if (WIFSTOPPED(status)) {
            const auto signal = WSTOPSIG(status);
            const auto event = static_cast<uint32_t>(status) >> 16;
            if (signal != SIGTRAP) {
                return 6;
            }
            if (event == MINIOS_LAB_FS_PTRACE_EVENT_EXEC) {
                unsigned long message = 0;
                if (procinfo_ptrace_call(MINIOS_LAB_FS_SECCOMP_PTRACE_GETEVENTMSG, tracee, 0,
                                         reinterpret_cast<uint64_t>(&message)) != 0 ||
                    message != static_cast<unsigned long>(tracee)) {
                    return 7;
                }
                siginfo_t info{};
                if (!procinfo_ptrace_get_siginfo(tracee, info)) {
                    return 8;
                }
                const auto expected_code =
                    static_cast<int32_t>((MINIOS_LAB_FS_PTRACE_EVENT_EXEC << 8) | static_cast<uint32_t>(SIGTRAP));
                if (info.si_signo != SIGTRAP || info.si_code != expected_code) {
                    return 8;
                }
                LabPtraceSyscallInfo syscall_info{};
                if (procinfo_ptrace_get_syscall_info(tracee, MINIOS_LAB_FS_PTRACE_SYSCALL_INFO_BYTES, syscall_info) !=
                        MINIOS_LAB_FS_PTRACE_SYSCALL_INFO_NONE_BYTES ||
                    syscall_info.op != MINIOS_LAB_FS_PTRACE_SYSCALL_INFO_NONE) {
                    return 9;
                }
                saw_exec = true;
            } else if (event == MINIOS_LAB_FS_PTRACE_EVENT_EXIT) {
                unsigned long message = 1;
                if (procinfo_ptrace_call(MINIOS_LAB_FS_SECCOMP_PTRACE_GETEVENTMSG, tracee, 0,
                                         reinterpret_cast<uint64_t>(&message)) != 0 ||
                    message != 0) {
                    return 10;
                }
                saw_exit = true;
            } else {
                return 11;
            }
            if (procinfo_ptrace_call(MINIOS_LAB_FS_SECCOMP_PTRACE_CONT, tracee, 0, 0) != 0) {
                return 12;
            }
            continue;
        }
        if (!WIFEXITED(status) || WEXITSTATUS(status) != 0) {
            return 13;
        }
        finished = true;
        break;
    }
    if (!finished || !saw_exec) {
        return 14;
    }
    if (!saw_exit) {
        return 14;
    }
    return 0;
}

int32_t procinfo_ptrace_exec_legacy_scenario() {
    const auto tracee = fork();
    if (tracee < 0) {
        return 1;
    }
    if (!tracee) {
        if (procinfo_ptrace_call(MINIOS_LAB_FS_SECCOMP_PTRACE_TRACEME, 0, 0, 0) != 0) {
            _exit(1);
        }
        if (raise(SIGSTOP) != 0) {
            _exit(2);
        }
        const char* const args[] = {"/musl", "ptraceexec", nullptr};
        const char* const environment[] = {"MINIOS_ENV=one", "SECOND=two", nullptr};
        execve("/musl", const_cast<char* const*>(args), const_cast<char* const*>(environment));
        _exit(3);
    }
    int32_t status = 0;
    if (!procinfo_wait_stopped(tracee, SIGSTOP, status)) {
        return 2;
    }
    if (procinfo_ptrace_call(MINIOS_LAB_FS_SECCOMP_PTRACE_CONT, tracee, 0, 0) != 0) {
        return 3;
    }
    status = 0;
    if (waitpid(tracee, &status, 0) != tracee) {
        return 4;
    }
    if (!WIFSTOPPED(status)) {
        return 5;
    }
    if (WSTOPSIG(status) != SIGTRAP) {
        return 5;
    }
    if ((static_cast<uint32_t>(status) >> 16) != 0) {
        return 5;
    }
    siginfo_t info{};
    if (!procinfo_ptrace_get_siginfo(tracee, info)) {
        return 6;
    }
    if (info.si_signo != SIGTRAP || info.si_code != 0) {
        return 6;
    }
    LabPtraceSyscallInfo syscall_info{};
    if (procinfo_ptrace_get_syscall_info(tracee, MINIOS_LAB_FS_PTRACE_SYSCALL_INFO_BYTES, syscall_info) !=
            MINIOS_LAB_FS_PTRACE_SYSCALL_INFO_NONE_BYTES ||
        syscall_info.op != MINIOS_LAB_FS_PTRACE_SYSCALL_INFO_NONE) {
        return 7;
    }
    if (procinfo_ptrace_call(MINIOS_LAB_FS_SECCOMP_PTRACE_CONT, tracee, 0, 0) != 0) {
        return 8;
    }
    if (!procinfo_wait_exited(tracee, 0, status)) {
        return 9;
    }
    return 0;
}

int32_t procinfo_ptrace_fpregset_scenario() {
    const auto tracee = fork();
    if (tracee < 0) {
        return 1;
    }
    if (!tracee) {
        if (procinfo_ptrace_call(MINIOS_LAB_FS_SECCOMP_PTRACE_TRACEME, 0, 0, 0) != 0) {
            _exit(1);
        }
        if (raise(SIGSTOP) != 0) {
            _exit(2);
        }
        _exit(0);
    }
    int32_t status = 0;
    if (!procinfo_wait_stopped(tracee, SIGSTOP, status)) {
        return 2;
    }
    LabPtraceFpstate expected{};
    for (uint32_t i = 0; i < MINIOS_LAB_FS_PTRACE_FP_REGISTER_COUNT; ++i) {
        expected.f[i] = MINIOS_LAB_FS_PTRACE_FP_PATTERN_BASE + i;
    }
    expected.fcsr = MINIOS_LAB_FS_PTRACE_FP_FCSR;
    expected.padding = 0;
    uint64_t length = sizeof(expected);
    if (procinfo_ptrace_regset_set(tracee, MINIOS_LAB_FS_PTRACE_NT_PRFPREG, &expected, length) != 0 ||
        length != sizeof(expected)) {
        return 3;
    }
    LabPtraceFpstate readback{};
    length = sizeof(readback);
    if (!procinfo_ptrace_get_fpregs(tracee, readback, length) || length != sizeof(readback)) {
        return 4;
    }
    if (memcmp(&expected, &readback, sizeof(expected)) != 0) {
        return 5;
    }
    unsigned char truncated[MINIOS_LAB_FS_PTRACE_FPREGSET_TRUNCATE_BYTES]{};
    length = sizeof(truncated);
    if (procinfo_ptrace_regset_get(tracee, MINIOS_LAB_FS_PTRACE_NT_PRFPREG, truncated, length) != 0 ||
        length != sizeof(expected)) {
        return 6;
    }
    if (memcmp(truncated, &expected, sizeof(expected)) != 0) {
        return 7;
    }
    uint64_t partial = 0;
    length = MINIOS_LAB_FS_PTRACE_FPREGSET_PARTIAL_BYTES;
    if (procinfo_ptrace_regset_get(tracee, MINIOS_LAB_FS_PTRACE_NT_PRFPREG, &partial, length) != 0) {
        return 8;
    }
    if (length != MINIOS_LAB_FS_PTRACE_FPREGSET_PARTIAL_BYTES) {
        return 8;
    }
    if (partial != expected.f[0]) {
        return 8;
    }
    LabPtraceFpstate prefix{};
    length = MINIOS_LAB_FS_PTRACE_FPREGSET_F_REGISTER_BYTES;
    if (procinfo_ptrace_regset_get(tracee, MINIOS_LAB_FS_PTRACE_NT_PRFPREG, &prefix, length) != 0 ||
        length != MINIOS_LAB_FS_PTRACE_FPREGSET_F_REGISTER_BYTES) {
        return 9;
    }
    if (memcmp(prefix.f, expected.f, sizeof(prefix.f)) != 0 || prefix.fcsr != 0) {
        return 10;
    }
    errno = 0;
    length = MINIOS_LAB_FS_PTRACE_FPREGSET_BAD_BYTES;
    if (procinfo_ptrace_regset_get(tracee, MINIOS_LAB_FS_PTRACE_NT_PRFPREG, &partial, length) != -1 ||
        errno != EINVAL) {
        return 11;
    }
    errno = 0;
    length = MINIOS_LAB_FS_PTRACE_FPREGSET_UNALIGNED_BYTES;
    if (procinfo_ptrace_regset_get(tracee, MINIOS_LAB_FS_PTRACE_NT_PRFPREG, &prefix, length) != -1 || errno != EINVAL) {
        return 12;
    }
    length = 0;
    if (procinfo_ptrace_regset_get(tracee, MINIOS_LAB_FS_PTRACE_NT_PRFPREG, &prefix, length) != 0 || length != 0) {
        return 13;
    }
    LabPtraceFpstate single = expected;
    single.f[0] = MINIOS_LAB_FS_PTRACE_FP_F0_UPDATED;
    length = MINIOS_LAB_FS_PTRACE_FPREGSET_PARTIAL_BYTES;
    if (procinfo_ptrace_regset_set(tracee, MINIOS_LAB_FS_PTRACE_NT_PRFPREG, &single, length) != 0 ||
        length != MINIOS_LAB_FS_PTRACE_FPREGSET_PARTIAL_BYTES) {
        return 14;
    }
    readback = {};
    length = sizeof(readback);
    if (!procinfo_ptrace_get_fpregs(tracee, readback, length) || length != sizeof(readback)) {
        return 15;
    }
    if (readback.f[0] != MINIOS_LAB_FS_PTRACE_FP_F0_UPDATED || readback.fcsr != expected.fcsr) {
        return 16;
    }
    for (uint32_t i = 1; i < MINIOS_LAB_FS_PTRACE_FP_REGISTER_COUNT; ++i) {
        if (readback.f[i] != expected.f[i]) {
            return 16;
        }
    }
    single.fcsr = MINIOS_LAB_FS_PTRACE_FP_FCSR_UPDATED;
    length = sizeof(single);
    if (procinfo_ptrace_regset_set(tracee, MINIOS_LAB_FS_PTRACE_NT_PRFPREG, &single, length) != 0 ||
        length != sizeof(single)) {
        return 17;
    }
    readback = {};
    length = sizeof(readback);
    if (!procinfo_ptrace_get_fpregs(tracee, readback, length)) {
        return 18;
    }
    if (length != sizeof(readback)) {
        return 18;
    }
    if (readback.fcsr != MINIOS_LAB_FS_PTRACE_FP_FCSR_UPDATED) {
        return 18;
    }
    errno = 0;
    length = MINIOS_LAB_FS_PTRACE_FPREGSET_PARTIAL_BYTES;
    if (procinfo_ptrace_regset_get(tracee, MINIOS_LAB_FS_PTRACE_UNKNOWN_NOTE, &partial, length) != -1 ||
        errno != EINVAL) {
        return 19;
    }
    const uint32_t legacy_requests[] = {MINIOS_LAB_FS_PTRACE_PEEKUSER_REQUEST, MINIOS_LAB_FS_PTRACE_POKEUSER_REQUEST,
                                        MINIOS_LAB_FS_PTRACE_GETFPREGS_REQUEST, MINIOS_LAB_FS_PTRACE_SETFPREGS_REQUEST};
    for (uint32_t i = 0; i < sizeof(legacy_requests) / sizeof(legacy_requests[0]); ++i) {
        errno = 0;
        if (procinfo_ptrace_call(legacy_requests[i], tracee, 0, 0) != -1 || errno != EIO) {
            return 20;
        }
    }
    uint64_t regs[MINIOS_LAB_FS_PTRACE_REGISTER_COUNT]{};
    length = 0;
    if (procinfo_ptrace_regset_get(tracee, MINIOS_LAB_FS_SECCOMP_PTRACE_NT_PRSTATUS, regs, length) != 0 ||
        length != 0) {
        return 21;
    }
    length = MINIOS_LAB_FS_PTRACE_REGISTER_PARTIAL_BYTES;
    if (procinfo_ptrace_regset_get(tracee, MINIOS_LAB_FS_SECCOMP_PTRACE_NT_PRSTATUS, regs, length) != 0 ||
        length != MINIOS_LAB_FS_PTRACE_REGISTER_PARTIAL_BYTES) {
        return 22;
    }
    errno = 0;
    length = MINIOS_LAB_FS_PTRACE_FPREGSET_BAD_BYTES;
    if (procinfo_ptrace_regset_get(tracee, MINIOS_LAB_FS_SECCOMP_PTRACE_NT_PRSTATUS, regs, length) != -1 ||
        errno != EINVAL) {
        return 23;
    }
    if (procinfo_ptrace_call(MINIOS_LAB_FS_SECCOMP_PTRACE_CONT, tracee, 0, 0) != 0) {
        return 24;
    }
    if (!procinfo_wait_exited(tracee, 0, status)) {
        return 25;
    }
    return 0;
}

int32_t procinfo_ptrace_seize_fork_event_scenario() {
    g_lab_ptrace_seize_event_go = 0;
    const auto tracee = fork();
    if (tracee < 0) {
        return 1;
    }
    if (!tracee) {
        while (!g_lab_ptrace_seize_event_go) {
        }
        const auto child = fork();
        if (child < 0) {
            _exit(1);
        }
        if (!child) {
            _exit(MINIOS_LAB_FS_PTRACE_EVENT_SEIZE_CHILD_EXIT_CODE);
        }
        _exit(0);
    }
    const uint32_t options = MINIOS_LAB_FS_PTRACE_O_TRACEFORK | MINIOS_LAB_FS_PTRACE_O_TRACEEXIT;
    if (procinfo_ptrace_call(MINIOS_LAB_FS_PTRACE_SEIZE_REQUEST, tracee, 0, options) != 0) {
        return 2;
    }
    if (procinfo_ptrace_call(MINIOS_LAB_FS_PTRACE_INTERRUPT_REQUEST, tracee, 0, 0) != 0) {
        return 3;
    }
    int32_t status = 0;
    if (!procinfo_wait_stopped(tracee, SIGTRAP, status) ||
        (static_cast<uint32_t>(status) >> 16) != MINIOS_LAB_FS_PTRACE_EVENT_STOP) {
        return 4;
    }
    if (procinfo_ptrace_call(MINIOS_LAB_FS_PTRACE_POKEDATA_REQUEST, tracee,
                             reinterpret_cast<uint64_t>(&g_lab_ptrace_seize_event_go), 1) != 0) {
        return 5;
    }
    if (procinfo_ptrace_call(MINIOS_LAB_FS_SECCOMP_PTRACE_CONT, tracee, 0, 0) != 0) {
        return 6;
    }
    pid_t child_pid = -1;
    bool saw_fork = false;
    bool saw_child_initial = false;
    bool saw_child_exit = false;
    bool saw_tracee_exit = false;
    bool saw_child_final = false;
    bool saw_tracee_final = false;
    for (uint32_t attempt = 0; attempt < MINIOS_LAB_FS_PTRACE_EVENT_MAX_WAITS; ++attempt) {
        if (saw_child_final && saw_tracee_final) {
            break;
        }
        status = 0;
        const auto waited = waitpid(-1, &status, 0);
        if (waited <= 0) {
            return 7;
        }
        if (waited == tracee) {
            if (WIFSTOPPED(status)) {
                const auto signal = WSTOPSIG(status);
                const auto event = static_cast<uint32_t>(status) >> 16;
                if (signal == SIGTRAP && event == MINIOS_LAB_FS_PTRACE_EVENT_FORK) {
                    unsigned long message = 0;
                    if (procinfo_ptrace_call(MINIOS_LAB_FS_SECCOMP_PTRACE_GETEVENTMSG, tracee, 0,
                                             reinterpret_cast<uint64_t>(&message)) != 0 ||
                        message == 0) {
                        return 8;
                    }
                    child_pid = static_cast<pid_t>(message);
                    saw_fork = true;
                } else if (signal == SIGTRAP && event == MINIOS_LAB_FS_PTRACE_EVENT_EXIT) {
                    unsigned long message = 1;
                    if (procinfo_ptrace_call(MINIOS_LAB_FS_SECCOMP_PTRACE_GETEVENTMSG, tracee, 0,
                                             reinterpret_cast<uint64_t>(&message)) != 0 ||
                        message != 0) {
                        return 9;
                    }
                    saw_tracee_exit = true;
                } else if (signal != SIGCHLD) {
                    return 10;
                }
                if (procinfo_ptrace_call(MINIOS_LAB_FS_SECCOMP_PTRACE_CONT, tracee, 0, 0) != 0) {
                    return 11;
                }
            } else if (WIFEXITED(status)) {
                if (WEXITSTATUS(status) != 0) {
                    return 12;
                }
                saw_tracee_final = true;
            } else {
                return 13;
            }
            continue;
        }
        if (child_pid < 0) {
            child_pid = waited;
        }
        if (waited != child_pid) {
            return 14;
        }
        if (WIFSTOPPED(status)) {
            const auto signal = WSTOPSIG(status);
            const auto event = static_cast<uint32_t>(status) >> 16;
            if (signal == SIGTRAP && event == MINIOS_LAB_FS_PTRACE_EVENT_STOP) {
                siginfo_t info{};
                if (!procinfo_ptrace_get_siginfo(waited, info)) {
                    return 15;
                }
                const auto expected_code =
                    static_cast<int32_t>((MINIOS_LAB_FS_PTRACE_EVENT_STOP << 8) | static_cast<uint32_t>(SIGTRAP));
                if (info.si_signo != SIGTRAP || info.si_code != expected_code) {
                    return 15;
                }
                if (info.si_pid != waited || info.si_uid != static_cast<uint32_t>(getuid())) {
                    return 15;
                }
                saw_child_initial = true;
            } else if (signal == SIGTRAP && event == MINIOS_LAB_FS_PTRACE_EVENT_EXIT) {
                unsigned long message = 0;
                if (procinfo_ptrace_call(MINIOS_LAB_FS_SECCOMP_PTRACE_GETEVENTMSG, waited, 0,
                                         reinterpret_cast<uint64_t>(&message)) != 0 ||
                    message != MINIOS_LAB_FS_PTRACE_EVENT_SEIZE_EXIT_MESSAGE) {
                    return 16;
                }
                saw_child_exit = true;
            } else {
                return 17;
            }
            if (procinfo_ptrace_call(MINIOS_LAB_FS_SECCOMP_PTRACE_CONT, waited, 0, 0) != 0) {
                return 18;
            }
        } else if (WIFEXITED(status)) {
            if (WEXITSTATUS(status) != MINIOS_LAB_FS_PTRACE_EVENT_SEIZE_CHILD_EXIT_CODE) {
                return 19;
            }
            saw_child_final = true;
        } else {
            return 20;
        }
    }
    if (!saw_fork || !saw_child_initial) {
        return 21;
    }
    if (!saw_child_exit || !saw_tracee_exit) {
        return 21;
    }
    if (!saw_child_final || !saw_tracee_final) {
        return 21;
    }
    return 0;
}

int32_t procinfo_ptrace_exitkill_scenario() {
    const auto tracee = fork();
    if (tracee < 0) {
        return 1;
    }
    if (!tracee) {
        for (;;) {
            pause();
        }
    }
    const auto tracer = fork();
    if (tracer < 0) {
        kill(tracee, SIGKILL);
        int32_t status = 0;
        (void)waitpid(tracee, &status, 0);
        return 2;
    }
    if (!tracer) {
        if (procinfo_ptrace_call(MINIOS_LAB_FS_PTRACE_ATTACH_REQUEST, tracee, 0, 0) != 0) {
            _exit(1);
        }
        int32_t status = 0;
        if (waitpid(tracee, &status, 0) != tracee) {
            _exit(2);
        }
        if (!WIFSTOPPED(status)) {
            _exit(2);
        }
        if (procinfo_ptrace_call(MINIOS_LAB_FS_SECCOMP_PTRACE_SETOPTIONS, tracee, 0, MINIOS_LAB_FS_PTRACE_O_EXITKILL) !=
            0) {
            _exit(3);
        }
        _exit(0);
    }
    int32_t tracer_status = 0;
    if (waitpid(tracer, &tracer_status, 0) != tracer) {
        kill(tracee, SIGKILL);
        int32_t status = 0;
        (void)waitpid(tracee, &status, 0);
        return 3;
    }
    if (!WIFEXITED(tracer_status) || WEXITSTATUS(tracer_status) != 0) {
        kill(tracee, SIGKILL);
        int32_t status = 0;
        (void)waitpid(tracee, &status, 0);
        return 4;
    }
    int32_t tracee_status = 0;
    if (waitpid(tracee, &tracee_status, 0) != tracee) {
        return 5;
    }
    if (!WIFSIGNALED(tracee_status) || WTERMSIG(tracee_status) != SIGKILL) {
        return 6;
    }
    return 0;
}

int32_t procinfo_ptrace_suspend_seccomp_scenario() {
    if (!running_minios()) {
        return 0;
    }
    const auto tracee = fork();
    if (tracee < 0) {
        return 1;
    }
    if (!tracee) {
        if (prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0) {
            _exit(1);
        }
        LabSockFilter filter[4] = {
            {MINIOS_LAB_FS_SECCOMP_LD_W_ABS, 0, 0, MINIOS_LAB_FS_SECCOMP_NR_DATA_OFFSET},
            {MINIOS_LAB_FS_SECCOMP_JMP_JEQ_K, 0, 1, MINIOS_LAB_FS_SECCOMP_SYSCALL_GETPID},
            {MINIOS_LAB_FS_SECCOMP_RET_K, 0, 0, MINIOS_LAB_FS_SECCOMP_RET_ERRNO | EPERM},
            {MINIOS_LAB_FS_SECCOMP_RET_K, 0, 0, MINIOS_LAB_FS_SECCOMP_RET_ALLOW},
        };
        auto program = make_sock_fprog(filter, 4);
        if (syscall(MINIOS_LAB_FS_SECCOMP_SYSCALL_NUMBER, MINIOS_LAB_FS_SECCOMP_OP_FILTER, 0, &program) != 0) {
            _exit(2);
        }
        if (procinfo_ptrace_call(MINIOS_LAB_FS_SECCOMP_PTRACE_TRACEME, 0, 0, 0) != 0) {
            _exit(3);
        }
        if (raise(SIGSTOP) != 0) {
            _exit(4);
        }
        const auto pid = syscall(SYS_getpid);
        _exit(pid == getpid() ? 0 : 5);
    }
    int32_t status = 0;
    if (!procinfo_wait_stopped(tracee, SIGSTOP, status)) {
        kill(tracee, SIGKILL);
        (void)waitpid(tracee, &status, 0);
        return 2;
    }
    if (procinfo_ptrace_call(MINIOS_LAB_FS_SECCOMP_PTRACE_SETOPTIONS, tracee, 0,
                             MINIOS_LAB_FS_PTRACE_O_SUSPEND_SECCOMP) != 0) {
        kill(tracee, SIGKILL);
        (void)waitpid(tracee, &status, 0);
        return 3;
    }
    if (procinfo_ptrace_call(MINIOS_LAB_FS_SECCOMP_PTRACE_CONT, tracee, 0, 0) != 0) {
        kill(tracee, SIGKILL);
        (void)waitpid(tracee, &status, 0);
        return 4;
    }
    if (!procinfo_wait_exited(tracee, 0, status)) {
        return 5;
    }
    const auto tracer = fork();
    if (tracer < 0) {
        return 6;
    }
    if (!tracer) {
        if (prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0) {
            _exit(1);
        }
        LabSockFilter allow_filter[1] = {{MINIOS_LAB_FS_SECCOMP_RET_K, 0, 0, MINIOS_LAB_FS_SECCOMP_RET_ALLOW}};
        auto program = make_sock_fprog(allow_filter, 1);
        if (syscall(MINIOS_LAB_FS_SECCOMP_SYSCALL_NUMBER, MINIOS_LAB_FS_SECCOMP_OP_FILTER, 0, &program) != 0) {
            _exit(2);
        }
        const auto child = fork();
        if (child < 0) {
            _exit(3);
        }
        if (!child) {
            if (procinfo_ptrace_call(MINIOS_LAB_FS_SECCOMP_PTRACE_TRACEME, 0, 0, 0) != 0) {
                _exit(1);
            }
            if (raise(SIGSTOP) != 0) {
                _exit(2);
            }
            _exit(0);
        }
        int32_t child_status = 0;
        if (waitpid(child, &child_status, 0) != child) {
            _exit(4);
        }
        if (!WIFSTOPPED(child_status)) {
            _exit(4);
        }
        errno = 0;
        if (procinfo_ptrace_call(MINIOS_LAB_FS_SECCOMP_PTRACE_SETOPTIONS, child, 0,
                                 MINIOS_LAB_FS_PTRACE_O_SUSPEND_SECCOMP) != -1 ||
            errno != EPERM) {
            _exit(5);
        }
        if (procinfo_ptrace_call(MINIOS_LAB_FS_PTRACE_DETACH_REQUEST, child, 0, 0) != 0) {
            _exit(6);
        }
        if (waitpid(child, &child_status, 0) != child) {
            _exit(7);
        }
        if (!WIFEXITED(child_status) || WEXITSTATUS(child_status) != 0) {
            _exit(7);
        }
        _exit(0);
    }
    if (!waited_child_ok(tracer)) {
        return 7;
    }
    return 0;
}

int32_t procinfo_ptrace_clone_ptrace_scenario() {
    int32_t control_pipe[2]{};
    if (pipe(control_pipe) != 0) {
        return 1;
    }
    const auto tracee = fork();
    if (tracee < 0) {
        close(control_pipe[0]);
        close(control_pipe[1]);
        return 1;
    }
    if (!tracee) {
        close(control_pipe[1]);
        if (procinfo_ptrace_call(MINIOS_LAB_FS_SECCOMP_PTRACE_TRACEME, 0, 0, 0) != 0) {
            _exit(1);
        }
        if (raise(SIGSTOP) != 0) {
            _exit(2);
        }
        const auto grandchild =
            syscall(SYS_clone, static_cast<long>(SIGCHLD | MINIOS_LAB_FS_CLONE_PTRACE_FLAG), 0, 0, 0, 0);
        if (grandchild < 0) {
            _exit(3);
        }
        if (!grandchild) {
            _exit(0);
        }
        char byte = 0;
        ssize_t result = 0;
        do {
            result = read(control_pipe[0], &byte, 1);
        } while (result < 0 && errno == EINTR);
        if (result != 1) {
            _exit(4);
        }
        int32_t status = 0;
        if (waitpid(static_cast<pid_t>(grandchild), &status, 0) != static_cast<pid_t>(grandchild)) {
            _exit(5);
        }
        if (!WIFEXITED(status) || WEXITSTATUS(status) != 0) {
            _exit(6);
        }
        _exit(0);
    }
    close(control_pipe[0]);
    int32_t status = 0;
    if (!procinfo_wait_stopped(tracee, SIGSTOP, status)) {
        close(control_pipe[1]);
        kill(tracee, SIGKILL);
        (void)waitpid(tracee, &status, 0);
        return 2;
    }
    if (procinfo_ptrace_call(MINIOS_LAB_FS_SECCOMP_PTRACE_CONT, tracee, 0, 0) != 0) {
        close(control_pipe[1]);
        kill(tracee, SIGKILL);
        (void)waitpid(tracee, &status, 0);
        return 3;
    }
    pid_t stopped = -1;
    for (;;) {
        const auto waited = waitpid(-1, &status, 0);
        if (waited < 0) {
            if (errno == EINTR) {
                continue;
            }
            close(control_pipe[1]);
            kill(tracee, SIGKILL);
            (void)waitpid(tracee, &status, 0);
            return 4;
        }
        if (waited == tracee) {
            close(control_pipe[1]);
            kill(tracee, SIGKILL);
            (void)waitpid(tracee, &status, 0);
            return 5;
        }
        if (!WIFSTOPPED(status)) {
            close(control_pipe[1]);
            return 6;
        }
        stopped = waited;
        break;
    }
    if (WSTOPSIG(status) != SIGSTOP) {
        close(control_pipe[1]);
        kill(tracee, SIGKILL);
        (void)waitpid(tracee, &status, 0);
        return 7;
    }
    if (procinfo_ptrace_call(MINIOS_LAB_FS_PTRACE_DETACH_REQUEST, stopped, 0, 0) != 0) {
        close(control_pipe[1]);
        kill(tracee, SIGKILL);
        (void)waitpid(tracee, &status, 0);
        return 8;
    }
    const char go = 1;
    (void)write(control_pipe[1], &go, 1);
    close(control_pipe[1]);
    for (;;) {
        if (waitpid(tracee, &status, 0) != tracee) {
            return 9;
        }
        if (!WIFSTOPPED(status)) {
            break;
        }
        if (procinfo_ptrace_call(MINIOS_LAB_FS_SECCOMP_PTRACE_CONT, tracee, 0, 0) != 0) {
            kill(tracee, SIGKILL);
            (void)waitpid(tracee, &status, 0);
            return 9;
        }
    }
    if (!WIFEXITED(status) || WEXITSTATUS(status) != 0) {
        return 9;
    }
    return 0;
}

int32_t procinfo_ptrace_clone_untraced_scenario() {
    const auto tracee = fork();
    if (tracee < 0) {
        return 1;
    }
    if (!tracee) {
        if (procinfo_ptrace_call(MINIOS_LAB_FS_SECCOMP_PTRACE_TRACEME, 0, 0, 0) != 0) {
            _exit(1);
        }
        if (raise(SIGSTOP) != 0) {
            _exit(2);
        }
        LabCloneArgs args{};
        args.flags = MINIOS_LAB_FS_CLONE_UNTRACED_FLAG;
        args.exit_signal = SIGCHLD;
        const auto child = syscall(SYS_clone3, &args, sizeof(args));
        if (child < 0) {
            _exit(3);
        }
        if (!child) {
            _exit(7);
        }
        int32_t status = 0;
        if (waitpid(static_cast<pid_t>(child), &status, 0) != static_cast<pid_t>(child)) {
            _exit(4);
        }
        if (!WIFEXITED(status) || WEXITSTATUS(status) != 7) {
            _exit(5);
        }
        _exit(0);
    }
    int32_t status = 0;
    if (!procinfo_wait_stopped(tracee, SIGSTOP, status)) {
        kill(tracee, SIGKILL);
        (void)waitpid(tracee, &status, 0);
        return 2;
    }
    if (procinfo_ptrace_call(MINIOS_LAB_FS_SECCOMP_PTRACE_SETOPTIONS, tracee, 0, MINIOS_LAB_FS_PTRACE_O_TRACEFORK) !=
        0) {
        kill(tracee, SIGKILL);
        (void)waitpid(tracee, &status, 0);
        return 3;
    }
    if (procinfo_ptrace_call(MINIOS_LAB_FS_SECCOMP_PTRACE_CONT, tracee, 0, 0) != 0) {
        kill(tracee, SIGKILL);
        (void)waitpid(tracee, &status, 0);
        return 4;
    }
    for (;;) {
        if (waitpid(tracee, &status, 0) != tracee) {
            return 5;
        }
        if (!WIFSTOPPED(status)) {
            break;
        }
        if (procinfo_ptrace_call(MINIOS_LAB_FS_SECCOMP_PTRACE_CONT, tracee, 0, 0) != 0) {
            kill(tracee, SIGKILL);
            (void)waitpid(tracee, &status, 0);
            return 5;
        }
    }
    if (!WIFEXITED(status) || WEXITSTATUS(status) != 0) {
        kill(tracee, SIGKILL);
        (void)waitpid(tracee, &status, 0);
        return 6;
    }
    return 0;
}

int32_t procinfo_ptrace_vfork_exit_scenario() {
    const auto tracee = fork();
    if (tracee < 0) {
        return 1;
    }
    if (!tracee) {
        if (procinfo_ptrace_call(MINIOS_LAB_FS_SECCOMP_PTRACE_TRACEME, 0, 0, 0) != 0) {
            _exit(1);
        }
        if (raise(SIGSTOP) != 0) {
            _exit(2);
        }
        const auto child = syscall(SYS_clone, static_cast<long>(SIGCHLD | MINIOS_LAB_FS_CLONE_VFORK_FLAG), 0, 0, 0, 0);
        if (child < 0) {
            _exit(3);
        }
        if (!child) {
            _exit(MINIOS_LAB_FS_PTRACE_EVENT_CHILD_EXIT_CODE);
        }
        _exit(0);
    }
    int32_t status = 0;
    if (!procinfo_wait_stopped(tracee, SIGSTOP, status)) {
        return 2;
    }
    const uint32_t options =
        MINIOS_LAB_FS_PTRACE_O_TRACEVFORK | MINIOS_LAB_FS_PTRACE_O_TRACEVFORKDONE | MINIOS_LAB_FS_PTRACE_O_TRACEEXIT;
    if (procinfo_ptrace_call(MINIOS_LAB_FS_SECCOMP_PTRACE_SETOPTIONS, tracee, 0, options) != 0) {
        return 3;
    }
    if (procinfo_ptrace_call(MINIOS_LAB_FS_SECCOMP_PTRACE_CONT, tracee, 0, 0) != 0) {
        return 4;
    }
    pid_t child_pid = -1;
    bool saw_vfork = false;
    bool saw_vfork_done = false;
    bool saw_child_initial = false;
    bool saw_child_exit = false;
    bool saw_tracee_exit = false;
    bool saw_child_final = false;
    bool saw_tracee_final = false;
    for (uint32_t attempt = 0; attempt < MINIOS_LAB_FS_PTRACE_EVENT_MAX_WAITS; ++attempt) {
        if (saw_child_final && saw_tracee_final) {
            break;
        }
        status = 0;
        const auto waited = waitpid(-1, &status, 0);
        if (waited <= 0) {
            return 5;
        }
        if (waited == tracee) {
            if (WIFSTOPPED(status)) {
                const auto signal = WSTOPSIG(status);
                const auto event = static_cast<uint32_t>(status) >> 16;
                if (signal == SIGTRAP && event == MINIOS_LAB_FS_PTRACE_EVENT_VFORK) {
                    unsigned long message = 0;
                    if (procinfo_ptrace_call(MINIOS_LAB_FS_SECCOMP_PTRACE_GETEVENTMSG, tracee, 0,
                                             reinterpret_cast<uint64_t>(&message)) != 0) {
                        return 6;
                    }
                    if (message == 0) {
                        return 6;
                    }
                    if (child_pid >= 0 && child_pid != static_cast<pid_t>(message)) {
                        return 6;
                    }
                    child_pid = static_cast<pid_t>(message);
                    siginfo_t info{};
                    if (!procinfo_ptrace_get_siginfo(tracee, info)) {
                        return 7;
                    }
                    const auto expected_code =
                        static_cast<int32_t>((MINIOS_LAB_FS_PTRACE_EVENT_VFORK << 8) | static_cast<uint32_t>(SIGTRAP));
                    if (info.si_signo != SIGTRAP || info.si_code != expected_code) {
                        return 7;
                    }
                    LabPtraceSyscallInfo syscall_info{};
                    if (procinfo_ptrace_get_syscall_info(tracee, MINIOS_LAB_FS_PTRACE_SYSCALL_INFO_BYTES,
                                                         syscall_info) !=
                            MINIOS_LAB_FS_PTRACE_SYSCALL_INFO_NONE_BYTES ||
                        syscall_info.op != MINIOS_LAB_FS_PTRACE_SYSCALL_INFO_NONE) {
                        return 8;
                    }
                    saw_vfork = true;
                } else if (signal == SIGTRAP && event == MINIOS_LAB_FS_PTRACE_EVENT_VFORK_DONE) {
                    unsigned long message = 0;
                    if (procinfo_ptrace_call(MINIOS_LAB_FS_SECCOMP_PTRACE_GETEVENTMSG, tracee, 0,
                                             reinterpret_cast<uint64_t>(&message)) != 0) {
                        return 9;
                    }
                    if (message == 0 || static_cast<pid_t>(message) != child_pid) {
                        return 9;
                    }
                    if (!saw_vfork || !saw_child_initial) {
                        return 10;
                    }
                    if (!saw_child_exit) {
                        return 10;
                    }
                    siginfo_t info{};
                    if (!procinfo_ptrace_get_siginfo(tracee, info)) {
                        return 11;
                    }
                    const auto expected_code = static_cast<int32_t>((MINIOS_LAB_FS_PTRACE_EVENT_VFORK_DONE << 8) |
                                                                    static_cast<uint32_t>(SIGTRAP));
                    if (info.si_signo != SIGTRAP || info.si_code != expected_code) {
                        return 11;
                    }
                    LabPtraceSyscallInfo syscall_info{};
                    if (procinfo_ptrace_get_syscall_info(tracee, MINIOS_LAB_FS_PTRACE_SYSCALL_INFO_BYTES,
                                                         syscall_info) !=
                            MINIOS_LAB_FS_PTRACE_SYSCALL_INFO_NONE_BYTES ||
                        syscall_info.op != MINIOS_LAB_FS_PTRACE_SYSCALL_INFO_NONE) {
                        return 12;
                    }
                    saw_vfork_done = true;
                } else if (signal == SIGTRAP && event == MINIOS_LAB_FS_PTRACE_EVENT_EXIT) {
                    unsigned long message = 1;
                    if (procinfo_ptrace_call(MINIOS_LAB_FS_SECCOMP_PTRACE_GETEVENTMSG, tracee, 0,
                                             reinterpret_cast<uint64_t>(&message)) != 0 ||
                        message != 0) {
                        return 13;
                    }
                    siginfo_t info{};
                    if (!procinfo_ptrace_get_siginfo(tracee, info)) {
                        return 14;
                    }
                    const auto expected_code =
                        static_cast<int32_t>((MINIOS_LAB_FS_PTRACE_EVENT_EXIT << 8) | static_cast<uint32_t>(SIGTRAP));
                    if (info.si_signo != SIGTRAP || info.si_code != expected_code) {
                        return 14;
                    }
                    saw_tracee_exit = true;
                } else if (signal == SIGCHLD && event == 0) {
                } else {
                    return 15;
                }
                if (procinfo_ptrace_call(MINIOS_LAB_FS_SECCOMP_PTRACE_CONT, tracee, 0, 0) != 0) {
                    return 16;
                }
            } else if (WIFEXITED(status)) {
                if (WEXITSTATUS(status) != 0) {
                    return 17;
                }
                saw_tracee_final = true;
            } else {
                return 18;
            }
            continue;
        }
        if (child_pid < 0) {
            child_pid = waited;
        }
        if (waited != child_pid) {
            return 19;
        }
        if (WIFSTOPPED(status)) {
            const auto signal = WSTOPSIG(status);
            const auto event = static_cast<uint32_t>(status) >> 16;
            if (signal == SIGSTOP && event == 0) {
                unsigned long message = 1;
                if (procinfo_ptrace_call(MINIOS_LAB_FS_SECCOMP_PTRACE_GETEVENTMSG, waited, 0,
                                         reinterpret_cast<uint64_t>(&message)) != 0 ||
                    message != 0) {
                    return 20;
                }
                siginfo_t info{};
                if (!procinfo_ptrace_get_siginfo(waited, info)) {
                    return 21;
                }
                if (info.si_signo != SIGSTOP || info.si_code != 0) {
                    return 21;
                }
                saw_child_initial = true;
            } else if (signal == SIGTRAP && event == MINIOS_LAB_FS_PTRACE_EVENT_EXIT) {
                unsigned long message = 0;
                if (procinfo_ptrace_call(MINIOS_LAB_FS_SECCOMP_PTRACE_GETEVENTMSG, waited, 0,
                                         reinterpret_cast<uint64_t>(&message)) != 0 ||
                    message != MINIOS_LAB_FS_PTRACE_EVENT_CHILD_EXIT_MESSAGE) {
                    return 22;
                }
                siginfo_t info{};
                if (!procinfo_ptrace_get_siginfo(waited, info)) {
                    return 23;
                }
                const auto expected_code =
                    static_cast<int32_t>((MINIOS_LAB_FS_PTRACE_EVENT_EXIT << 8) | static_cast<uint32_t>(SIGTRAP));
                if (info.si_signo != SIGTRAP || info.si_code != expected_code) {
                    return 23;
                }
                saw_child_exit = true;
            } else {
                return 24;
            }
            if (procinfo_ptrace_call(MINIOS_LAB_FS_SECCOMP_PTRACE_CONT, waited, 0, 0) != 0) {
                return 25;
            }
        } else if (WIFEXITED(status)) {
            if (WEXITSTATUS(status) != MINIOS_LAB_FS_PTRACE_EVENT_CHILD_EXIT_CODE) {
                return 26;
            }
            saw_child_final = true;
        } else {
            return 27;
        }
    }
    if (!saw_vfork || !saw_vfork_done) {
        return 28;
    }
    if (!saw_child_initial || !saw_child_exit) {
        return 28;
    }
    if (!saw_tracee_exit || !saw_child_final) {
        return 28;
    }
    if (!saw_tracee_final) {
        return 28;
    }
    return 0;
}

int32_t procinfo_ptrace_vfork_exec_scenario() {
    const auto tracee = fork();
    if (tracee < 0) {
        return 1;
    }
    if (!tracee) {
        if (procinfo_ptrace_call(MINIOS_LAB_FS_SECCOMP_PTRACE_TRACEME, 0, 0, 0) != 0) {
            _exit(1);
        }
        if (raise(SIGSTOP) != 0) {
            _exit(2);
        }
        const auto child = syscall(SYS_clone, static_cast<long>(SIGCHLD | MINIOS_LAB_FS_CLONE_VFORK_FLAG), 0, 0, 0, 0);
        if (child < 0) {
            _exit(3);
        }
        if (!child) {
            const char* const args[] = {"/musl", "vforkexecchild", nullptr};
            const char* const environment[] = {"MINIOS_ENV=one", nullptr};
            execve("/musl", const_cast<char* const*>(args), const_cast<char* const*>(environment));
            _exit(4);
        }
        _exit(0);
    }
    int32_t status = 0;
    if (!procinfo_wait_stopped(tracee, SIGSTOP, status)) {
        return 2;
    }
    const uint32_t options =
        MINIOS_LAB_FS_PTRACE_O_TRACEVFORK | MINIOS_LAB_FS_PTRACE_O_TRACEVFORKDONE | MINIOS_LAB_FS_PTRACE_O_TRACEEXEC;
    if (procinfo_ptrace_call(MINIOS_LAB_FS_SECCOMP_PTRACE_SETOPTIONS, tracee, 0, options) != 0) {
        return 3;
    }
    if (procinfo_ptrace_call(MINIOS_LAB_FS_SECCOMP_PTRACE_CONT, tracee, 0, 0) != 0) {
        return 4;
    }
    pid_t child_pid = -1;
    bool saw_vfork = false;
    bool saw_vfork_done = false;
    bool saw_child_initial = false;
    bool saw_child_exec = false;
    bool child_killed = false;
    bool saw_child_final = false;
    bool saw_tracee_final = false;
    for (uint32_t attempt = 0; attempt < MINIOS_LAB_FS_PTRACE_EVENT_MAX_WAITS; ++attempt) {
        if (saw_child_final && saw_tracee_final) {
            break;
        }
        status = 0;
        const auto waited = waitpid(-1, &status, 0);
        if (waited <= 0) {
            return 5;
        }
        if (waited == tracee) {
            if (WIFSTOPPED(status)) {
                const auto signal = WSTOPSIG(status);
                const auto event = static_cast<uint32_t>(status) >> 16;
                if (signal == SIGTRAP && event == MINIOS_LAB_FS_PTRACE_EVENT_VFORK) {
                    unsigned long message = 0;
                    if (procinfo_ptrace_call(MINIOS_LAB_FS_SECCOMP_PTRACE_GETEVENTMSG, tracee, 0,
                                             reinterpret_cast<uint64_t>(&message)) != 0) {
                        return 6;
                    }
                    if (message == 0) {
                        return 6;
                    }
                    if (child_pid >= 0 && child_pid != static_cast<pid_t>(message)) {
                        return 6;
                    }
                    child_pid = static_cast<pid_t>(message);
                    saw_vfork = true;
                } else if (signal == SIGTRAP && event == MINIOS_LAB_FS_PTRACE_EVENT_VFORK_DONE) {
                    unsigned long message = 0;
                    if (procinfo_ptrace_call(MINIOS_LAB_FS_SECCOMP_PTRACE_GETEVENTMSG, tracee, 0,
                                             reinterpret_cast<uint64_t>(&message)) != 0) {
                        return 7;
                    }
                    if (message == 0 || static_cast<pid_t>(message) != child_pid) {
                        return 7;
                    }
                    if (!saw_vfork || !saw_child_initial) {
                        return 8;
                    }
                    if (saw_child_final) {
                        return 8;
                    }
                    siginfo_t info{};
                    if (!procinfo_ptrace_get_siginfo(tracee, info)) {
                        return 9;
                    }
                    const auto expected_code = static_cast<int32_t>((MINIOS_LAB_FS_PTRACE_EVENT_VFORK_DONE << 8) |
                                                                    static_cast<uint32_t>(SIGTRAP));
                    if (info.si_signo != SIGTRAP || info.si_code != expected_code) {
                        return 9;
                    }
                    saw_vfork_done = true;
                } else if (signal == SIGCHLD && event == 0) {
                } else {
                    return 10;
                }
                if (procinfo_ptrace_call(MINIOS_LAB_FS_SECCOMP_PTRACE_CONT, tracee, 0, 0) != 0) {
                    return 11;
                }
                if (saw_vfork_done && saw_child_exec) {
                    if (!child_killed) {
                        if (kill(child_pid, SIGKILL) != 0) {
                            return 23;
                        }
                        child_killed = true;
                    }
                }
            } else if (WIFEXITED(status)) {
                if (WEXITSTATUS(status) != 0) {
                    return 12;
                }
                saw_tracee_final = true;
            } else {
                return 13;
            }
            continue;
        }
        if (child_pid < 0) {
            child_pid = waited;
        }
        if (waited != child_pid) {
            return 14;
        }
        if (WIFSTOPPED(status)) {
            const auto signal = WSTOPSIG(status);
            const auto event = static_cast<uint32_t>(status) >> 16;
            if (signal == SIGSTOP && event == 0) {
                unsigned long message = 1;
                if (procinfo_ptrace_call(MINIOS_LAB_FS_SECCOMP_PTRACE_GETEVENTMSG, waited, 0,
                                         reinterpret_cast<uint64_t>(&message)) != 0 ||
                    message != 0) {
                    return 15;
                }
                siginfo_t info{};
                if (!procinfo_ptrace_get_siginfo(waited, info)) {
                    return 16;
                }
                if (info.si_signo != SIGSTOP || info.si_code != 0) {
                    return 16;
                }
                saw_child_initial = true;
            } else if (signal == SIGTRAP && event == MINIOS_LAB_FS_PTRACE_EVENT_EXEC) {
                unsigned long message = 0;
                if (procinfo_ptrace_call(MINIOS_LAB_FS_SECCOMP_PTRACE_GETEVENTMSG, waited, 0,
                                         reinterpret_cast<uint64_t>(&message)) != 0 ||
                    static_cast<pid_t>(message) != child_pid) {
                    return 17;
                }
                siginfo_t info{};
                if (!procinfo_ptrace_get_siginfo(waited, info)) {
                    return 18;
                }
                const auto expected_code =
                    static_cast<int32_t>((MINIOS_LAB_FS_PTRACE_EVENT_EXEC << 8) | static_cast<uint32_t>(SIGTRAP));
                if (info.si_signo != SIGTRAP || info.si_code != expected_code) {
                    return 18;
                }
                saw_child_exec = true;
            } else {
                return 19;
            }
            if (procinfo_ptrace_call(MINIOS_LAB_FS_SECCOMP_PTRACE_CONT, waited, 0, 0) != 0) {
                return 20;
            }
        } else if (WIFSIGNALED(status)) {
            if (WTERMSIG(status) != SIGKILL) {
                return 21;
            }
            saw_child_final = true;
        } else {
            return 22;
        }
        if (saw_vfork_done && saw_child_exec) {
            if (!child_killed) {
                if (kill(child_pid, SIGKILL) != 0) {
                    return 23;
                }
                child_killed = true;
            }
        }
    }
    if (!saw_vfork || !saw_vfork_done) {
        return 24;
    }
    if (!saw_child_initial || !saw_child_exec) {
        return 24;
    }
    if (!child_killed || !saw_child_final) {
        return 24;
    }
    if (!saw_tracee_final) {
        return 24;
    }
    return 0;
}

int32_t procinfo_ptrace_listen_group_stop_scenario() {
    g_lab_ptrace_listen_spin = 1;
    const auto child = fork();
    if (child < 0) {
        return 1;
    }
    if (!child) {
        while (g_lab_ptrace_listen_spin) {
        }
        _exit(0);
    }
    if (procinfo_ptrace_call(MINIOS_LAB_FS_PTRACE_SEIZE_REQUEST, child, 0, 0) != 0) {
        return 2;
    }
    if (kill(child, SIGSTOP) != 0) {
        return 3;
    }
    int32_t status = 0;
    if (waitpid(child, &status, 0) != child) {
        return 4;
    }
    if (!WIFSTOPPED(status) || WSTOPSIG(status) != SIGSTOP) {
        return 5;
    }
    if ((static_cast<uint32_t>(status) >> 16) != 0) {
        return 5;
    }
    if (procinfo_ptrace_call(MINIOS_LAB_FS_SECCOMP_PTRACE_CONT, child, 0, SIGSTOP) != 0) {
        return 6;
    }
    status = 0;
    if (waitpid(child, &status, 0) != child) {
        return 7;
    }
    if (!WIFSTOPPED(status)) {
        return 8;
    }
    if (WSTOPSIG(status) != SIGSTOP) {
        return 9;
    }
    if ((static_cast<uint32_t>(status) >> 16) != MINIOS_LAB_FS_PTRACE_EVENT_STOP) {
        return 10;
    }
    siginfo_t info{};
    if (!procinfo_ptrace_get_siginfo(child, info)) {
        return 11;
    }
    if (info.si_signo != SIGSTOP) {
        return 12;
    }
    const auto group_stop_code =
        static_cast<int32_t>((MINIOS_LAB_FS_PTRACE_EVENT_STOP << 8) | static_cast<uint32_t>(SIGSTOP));
    if (info.si_code != group_stop_code) {
        return 13;
    }
    if (info.si_pid != child) {
        return 14;
    }
    if (info.si_uid != static_cast<uint32_t>(getuid())) {
        return 15;
    }
    if (procinfo_ptrace_call(MINIOS_LAB_FS_PTRACE_LISTEN_REQUEST, child, 0, 0) != 0) {
        return 16;
    }
    int32_t listen_status = 0;
    if (waitpid(child, &listen_status, WNOHANG) != 0) {
        return 17;
    }
    if (kill(child, SIGCONT) != 0) {
        return 18;
    }
    status = 0;
    if (waitpid(child, &status, 0) != child) {
        return 19;
    }
    if (!WIFSTOPPED(status)) {
        return 20;
    }
    if (WSTOPSIG(status) != SIGTRAP) {
        return 21;
    }
    if ((static_cast<uint32_t>(status) >> 16) != MINIOS_LAB_FS_PTRACE_EVENT_STOP) {
        return 22;
    }
    info = {};
    if (!procinfo_ptrace_get_siginfo(child, info)) {
        return 23;
    }
    const auto continue_event_code =
        static_cast<int32_t>((MINIOS_LAB_FS_PTRACE_EVENT_STOP << 8) | static_cast<uint32_t>(SIGTRAP));
    if (info.si_signo != SIGTRAP) {
        return 24;
    }
    if (info.si_code != continue_event_code) {
        return 25;
    }
    if (info.si_pid != child) {
        return 26;
    }
    if (info.si_uid != static_cast<uint32_t>(getuid())) {
        return 27;
    }
    if (procinfo_ptrace_call(MINIOS_LAB_FS_SECCOMP_PTRACE_CONT, child, 0, 0) != 0) {
        return 28;
    }
    if (procinfo_ptrace_call(MINIOS_LAB_FS_PTRACE_INTERRUPT_REQUEST, child, 0, 0) != 0) {
        return 29;
    }
    status = 0;
    if (waitpid(child, &status, 0) != child) {
        return 30;
    }
    if (!WIFSTOPPED(status)) {
        return 31;
    }
    if (WSTOPSIG(status) != SIGTRAP) {
        return 32;
    }
    if ((static_cast<uint32_t>(status) >> 16) != MINIOS_LAB_FS_PTRACE_EVENT_STOP) {
        return 33;
    }
    if (procinfo_ptrace_call(MINIOS_LAB_FS_PTRACE_LISTEN_REQUEST, child, 0, 0) != 0) {
        return 34;
    }
    listen_status = 0;
    if (waitpid(child, &listen_status, WNOHANG) != 0) {
        return 35;
    }
    if (kill(child, SIGCONT) != 0) {
        return 36;
    }
    status = 0;
    if (waitpid(child, &status, 0) != child) {
        return 37;
    }
    if (!WIFSTOPPED(status)) {
        return 38;
    }
    if (WSTOPSIG(status) != SIGTRAP) {
        return 39;
    }
    if ((static_cast<uint32_t>(status) >> 16) != MINIOS_LAB_FS_PTRACE_EVENT_STOP) {
        return 40;
    }
    info = {};
    if (!procinfo_ptrace_get_siginfo(child, info)) {
        return 41;
    }
    if (info.si_signo != SIGTRAP) {
        return 42;
    }
    if (info.si_code != continue_event_code) {
        return 43;
    }
    if (info.si_pid != child) {
        return 44;
    }
    if (info.si_uid != static_cast<uint32_t>(getuid())) {
        return 45;
    }
    if (procinfo_ptrace_call(MINIOS_LAB_FS_PTRACE_DETACH_REQUEST, child, 0, 0) != 0) {
        return 46;
    }
    if (kill(child, SIGKILL) != 0) {
        return 47;
    }
    status = 0;
    if (waitpid(child, &status, 0) != child) {
        return 48;
    }
    if (!WIFSIGNALED(status) || WTERMSIG(status) != SIGKILL) {
        return 49;
    }
    return 0;
}

int32_t procinfo_ptrace_core() {
    const int32_t checks[] = {
        procinfo_ptrace_peek_scenario(),
        procinfo_ptrace_signal_scenario(),
        procinfo_ptrace_attach_scenario(),
        procinfo_ptrace_seize_scenario(),
        procinfo_ptrace_syscall_scenario(),
        procinfo_ptrace_siginfo_scenario(),
        procinfo_ptrace_sigmask_scenario(),
        procinfo_ptrace_seccomp_filter_scenario(),
        procinfo_ptrace_kill_scenario(),
        procinfo_ptrace_singlestep_scenario(),
        procinfo_ptrace_thread_scenario(),
        procinfo_ptrace_fork_event_scenario(),
        procinfo_ptrace_clone_event_scenario(),
        procinfo_ptrace_exec_event_scenario(),
        procinfo_ptrace_exec_legacy_scenario(),
        procinfo_ptrace_fpregset_scenario(),
        procinfo_ptrace_seize_fork_event_scenario(),
        procinfo_ptrace_exitkill_scenario(),
        procinfo_ptrace_suspend_seccomp_scenario(),
        procinfo_ptrace_clone_ptrace_scenario(),
        procinfo_ptrace_clone_untraced_scenario(),
        procinfo_ptrace_vfork_exit_scenario(),
        procinfo_ptrace_vfork_exec_scenario(),
        procinfo_ptrace_listen_group_stop_scenario(),
    };
    for (size_t i = 0; i < sizeof(checks) / sizeof(checks[0]); ++i) {
        if (checks[i] != 0) {
            return static_cast<int32_t>(10 * (i + 1)) + checks[i];
        }
    }
    return 0;
}

long install_seccomp_filter_program(LabSockFilter* filter, size_t length, unsigned long flags) {
    auto program = make_sock_fprog(filter, length);
    return syscall(MINIOS_LAB_FS_SECCOMP_SYSCALL_NUMBER, MINIOS_LAB_FS_SECCOMP_OP_FILTER, flags,
                   reinterpret_cast<unsigned long>(&program));
}

LabSockFilter* make_deny_syscall_filter(LabSockFilter (&storage)[4], uint32_t number, uint32_t action) {
    storage[0] = {MINIOS_LAB_FS_SECCOMP_LD_W_ABS, 0, 0, MINIOS_LAB_FS_SECCOMP_NR_DATA_OFFSET};
    storage[1] = {MINIOS_LAB_FS_SECCOMP_JMP_JEQ_K, 0, 1, number};
    storage[2] = {MINIOS_LAB_FS_SECCOMP_RET_K, 0, 0, action};
    storage[3] = {MINIOS_LAB_FS_SECCOMP_RET_K, 0, 0, MINIOS_LAB_FS_SECCOMP_RET_ALLOW};
    return storage;
}

bool read_tid_status(int32_t tid, char* buffer, size_t capacity, size_t& length) {
    constexpr char MINIOS_LAB_FS_SECCOMP_PROC_PREFIX[] = "/proc/";
    constexpr char MINIOS_LAB_FS_SECCOMP_STATUS_SUFFIX[] = "/status";
    if (tid <= 0) {
        return false;
    }
    char path[64]{};
    size_t used = 0;
    const auto prefix_length = strlen(MINIOS_LAB_FS_SECCOMP_PROC_PREFIX);
    memcpy(path, MINIOS_LAB_FS_SECCOMP_PROC_PREFIX, prefix_length);
    used += prefix_length;
    char digits[16]{};
    size_t count = 0;
    auto value = static_cast<uint32_t>(tid);
    do {
        digits[count++] = static_cast<char>('0' + value % 10);
        value /= 10;
    } while (value);
    for (size_t i = 0; i < count; ++i) {
        path[used++] = digits[count - 1 - i];
    }
    const auto suffix_length = strlen(MINIOS_LAB_FS_SECCOMP_STATUS_SUFFIX);
    if (used + suffix_length >= sizeof(path)) {
        return false;
    }
    memcpy(path + used, MINIOS_LAB_FS_SECCOMP_STATUS_SUFFIX, suffix_length + 1);
    return read_status_text(path, buffer, capacity, length);
}

struct LabSeccompThreadState {
    volatile int32_t stage = 0;
    volatile int32_t go = 0;
    volatile int32_t done = 0;
    int32_t tid = 0;
    int32_t result = 0;
    int32_t result2 = 0;
};

void* lab_seccomp_independent_worker(void* raw) {
    auto* state = static_cast<LabSeccompThreadState*>(raw);
    state->tid = static_cast<int32_t>(syscall(SYS_gettid));
    errno = 0;
    if (syscall(SYS_getpid) != -1 || errno != EPERM) {
        state->result = -1;
        state->stage = 1;
        return nullptr;
    }
    LabSockFilter filter[4]{};
    auto* program = make_deny_syscall_filter(filter, MINIOS_LAB_FS_SECCOMP_SYSCALL_GETPPID,
                                             MINIOS_LAB_FS_SECCOMP_RET_ERRNO | ENOENT);
    if (install_seccomp_filter_program(program, 4, 0) != 0) {
        state->result = -2;
        state->stage = 1;
        return nullptr;
    }
    errno = 0;
    if (syscall(SYS_getppid) != -1 || errno != ENOENT) {
        state->result2 = -3;
    } else {
        state->result2 = 1;
    }
    state->result = 1;
    state->stage = 2;
    while (!state->go) {
        sched_yield();
    }
    return nullptr;
}

int32_t procinfo_seccomp_thread_independent_child() {
    if (prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0) {
        return 1;
    }
    LabSockFilter filter[4]{};
    auto* program =
        make_deny_syscall_filter(filter, MINIOS_LAB_FS_SECCOMP_SYSCALL_GETPID, MINIOS_LAB_FS_SECCOMP_RET_ERRNO | EPERM);
    if (install_seccomp_filter_program(program, 4, 0) != 0) {
        return 2;
    }
    errno = 0;
    if (syscall(SYS_getpid) != -1 || errno != EPERM) {
        return 3;
    }
    if (syscall(SYS_getppid) < 0) {
        return 4;
    }
    LabSeccompThreadState state{};
    pthread_t worker{};
    if (pthread_create(&worker, nullptr, lab_seccomp_independent_worker, &state) != 0) {
        return 5;
    }
    for (int32_t attempt = 0; attempt < 1000000 && state.stage == 0; ++attempt) {
        sched_yield();
    }
    if (state.stage != 2) {
        return 6;
    }
    if (state.tid <= 0) {
        return 7;
    }
    char status[2048]{};
    size_t status_length = 0;
    if (!read_tid_status(state.tid, status, sizeof(status), status_length)) {
        return 8;
    }
    if (!status_number_equals(status, "Seccomp:", 2)) {
        return 8;
    }
    if (!status_number_equals(status, "Seccomp_filters:", 2)) {
        return 8;
    }
    if (!read_status_text("/proc/self/status", status, sizeof(status), status_length)) {
        return 9;
    }
    if (!status_number_equals(status, "Seccomp_filters:", 1)) {
        return 9;
    }
    if (syscall(SYS_getppid) < 0) {
        return 10;
    }
    state.go = 1;
    if (pthread_join(worker, nullptr) != 0) {
        return 11;
    }
    if (state.result != 1) {
        return 11;
    }
    if (state.result2 != 1) {
        return 11;
    }
    const auto child = fork();
    if (child < 0) {
        return 12;
    }
    if (!child) {
        errno = 0;
        if (syscall(SYS_getpid) != -1 || errno != EPERM) {
            _exit(1);
        }
        if (syscall(SYS_getppid) < 0) {
            _exit(2);
        }
        _exit(0);
    }
    if (!waited_child_ok(child)) {
        return 13;
    }
    return 0;
}

void* lab_seccomp_tsync_worker(void* raw) {
    auto* state = static_cast<LabSeccompThreadState*>(raw);
    state->tid = static_cast<int32_t>(syscall(SYS_gettid));
    state->stage = 1;
    while (!state->go) {
        sched_yield();
    }
    errno = 0;
    state->result = (syscall(SYS_getpid) == -1 && errno == EPERM) ? 1 : 0;
    state->result2 = prctl(PR_GET_NO_NEW_PRIVS, 0, 0, 0, 0) == 1 ? 1 : 0;
    state->stage = 2;
    return nullptr;
}

int32_t procinfo_seccomp_tsync_child() {
    if (prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0) {
        return 1;
    }
    LabSeccompThreadState state{};
    pthread_t worker{};
    if (pthread_create(&worker, nullptr, lab_seccomp_tsync_worker, &state) != 0) {
        return 2;
    }
    for (int32_t attempt = 0; attempt < 1000000 && state.stage == 0; ++attempt) {
        sched_yield();
    }
    if (state.stage != 1) {
        return 3;
    }
    LabSockFilter filter[4]{};
    auto* program =
        make_deny_syscall_filter(filter, MINIOS_LAB_FS_SECCOMP_SYSCALL_GETPID, MINIOS_LAB_FS_SECCOMP_RET_ERRNO | EPERM);
    if (install_seccomp_filter_program(program, 4, MINIOS_LAB_FS_SECCOMP_FILTER_FLAG_TSYNC) != 0) {
        return 4;
    }
    state.go = 1;
    if (pthread_join(worker, nullptr) != 0) {
        return 5;
    }
    if (state.result != 1) {
        return 5;
    }
    if (state.result2 != 1) {
        return 5;
    }
    errno = 0;
    if (syscall(SYS_getpid) != -1 || errno != EPERM) {
        return 6;
    }
    return 0;
}

void* lab_seccomp_tsync_diverge_worker(void* raw) {
    auto* state = static_cast<LabSeccompThreadState*>(raw);
    state->tid = static_cast<int32_t>(syscall(SYS_gettid));
    LabSockFilter filter[1] = {{MINIOS_LAB_FS_SECCOMP_RET_K, 0, 0, MINIOS_LAB_FS_SECCOMP_RET_ALLOW}};
    state->result = install_seccomp_filter_program(filter, 1, 0) == 0 ? 1 : -1;
    state->stage = 1;
    while (!state->go) {
        sched_yield();
    }
    state->result2 = syscall(SYS_getpid) >= 0 ? 1 : 0;
    return nullptr;
}

int32_t procinfo_seccomp_tsync_diverge_child() {
    if (prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0) {
        return 1;
    }
    LabSockFilter base_filter[1] = {{MINIOS_LAB_FS_SECCOMP_RET_K, 0, 0, MINIOS_LAB_FS_SECCOMP_RET_ALLOW}};
    if (install_seccomp_filter_program(base_filter, 1, 0) != 0) {
        return 2;
    }
    LabSeccompThreadState state{};
    pthread_t worker{};
    if (pthread_create(&worker, nullptr, lab_seccomp_tsync_diverge_worker, &state) != 0) {
        return 3;
    }
    for (int32_t attempt = 0; attempt < 1000000 && state.stage == 0; ++attempt) {
        sched_yield();
    }
    if (state.stage != 1) {
        return 4;
    }
    if (state.result != 1) {
        return 4;
    }
    if (state.tid <= 0) {
        return 4;
    }
    LabSockFilter filter[4]{};
    auto* program =
        make_deny_syscall_filter(filter, MINIOS_LAB_FS_SECCOMP_SYSCALL_GETPID, MINIOS_LAB_FS_SECCOMP_RET_ERRNO | EPERM);
    const auto failed = install_seccomp_filter_program(program, 4, MINIOS_LAB_FS_SECCOMP_FILTER_FLAG_TSYNC);
    if (failed != state.tid) {
        return 5;
    }
    errno = 0;
    if (syscall(SYS_getpid) < 0) {
        return 6;
    }
    errno = 0;
    const auto failed_esrch = install_seccomp_filter_program(
        program, 4, MINIOS_LAB_FS_SECCOMP_FILTER_FLAG_TSYNC | MINIOS_LAB_FS_SECCOMP_FILTER_FLAG_TSYNC_ESRCH);
    if (failed_esrch != -1 || errno != ESRCH) {
        return 7;
    }
    if (syscall(SYS_getpid) < 0) {
        return 8;
    }
    state.go = 1;
    if (pthread_join(worker, nullptr) != 0) {
        return 9;
    }
    if (state.result2 != 1) {
        return 9;
    }
    LabSockFilter allow_filter[1] = {{MINIOS_LAB_FS_SECCOMP_RET_K, 0, 0, MINIOS_LAB_FS_SECCOMP_RET_ALLOW}};
    if (install_seccomp_filter_program(allow_filter, 1, MINIOS_LAB_FS_SECCOMP_FILTER_FLAG_TSYNC_ESRCH) != 0) {
        return 10;
    }
    if (syscall(SYS_getpid) < 0) {
        return 11;
    }
    return 0;
}

void* lab_seccomp_strict_thread_worker(void* raw) {
    auto* state = static_cast<LabSeccompThreadState*>(raw);
    state->tid = static_cast<int32_t>(syscall(SYS_gettid));
    if (prctl(PR_SET_SECCOMP, MINIOS_LAB_FS_SECCOMP_MODE_STRICT, 0, 0, 0) != 0) {
        state->result = -1;
        state->stage = 2;
        return nullptr;
    }
    state->result = 1;
    state->stage = 1;
    while (!state->go) {
    }
    (void)syscall(SYS_getpid);
    state->result = 2;
    state->done = 1;
    return nullptr;
}

int32_t procinfo_seccomp_strict_thread_child() {
    if (prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0) {
        return 1;
    }
    LabSeccompThreadState state{};
    pthread_t worker{};
    if (pthread_create(&worker, nullptr, lab_seccomp_strict_thread_worker, &state) != 0) {
        return 2;
    }
    for (int32_t attempt = 0; attempt < 1000000 && state.stage == 0; ++attempt) {
        sched_yield();
    }
    if (state.stage != 1) {
        return 3;
    }
    if (state.result != 1) {
        return 3;
    }
    if (state.tid <= 0) {
        return 3;
    }
    LabSockFilter allow_filter[1] = {{MINIOS_LAB_FS_SECCOMP_RET_K, 0, 0, MINIOS_LAB_FS_SECCOMP_RET_ALLOW}};
    const auto failed = install_seccomp_filter_program(allow_filter, 1, MINIOS_LAB_FS_SECCOMP_FILTER_FLAG_TSYNC);
    if (failed != state.tid) {
        return 4;
    }
    state.go = 1;
    wait_monotonic_ns(5000000);
    if (state.done != 0) {
        return 5;
    }
    if (syscall(SYS_getpid) <= 0) {
        return 6;
    }
    return 0;
}

int32_t procinfo_seccomp_log_child(uint32_t action, uint32_t number, uint32_t flags) {
    if (prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0) {
        return 1;
    }
    LabSockFilter filter[4]{};
    auto* program = make_deny_syscall_filter(filter, number, action);
    if (install_seccomp_filter_program(program, 4, flags) != 0) {
        return 2;
    }
    errno = 0;
    const auto result = syscall(number);
    if (action == MINIOS_LAB_FS_SECCOMP_RET_LOG) {
        return result >= 0 ? 0 : 3;
    }
    if (result != -1 || errno != MINIOS_LAB_FS_SECCOMP_LOG_ERRNO_DATA) {
        return 4;
    }
    return syscall(SYS_getppid) >= 0 ? 0 : 5;
}

int32_t procinfo_seccomp_sysctl() {
    if (!directory_has_entry("/proc/sys/kernel", "seccomp")) {
        return 1;
    }
    if (!directory_has_entry("/proc/sys/kernel/seccomp", "actions_avail")) {
        return 1;
    }
    if (!directory_has_entry("/proc/sys/kernel/seccomp", "actions_logged")) {
        return 1;
    }
    char avail[256]{};
    size_t avail_length = 0;
    if (!read_status_text("/proc/sys/kernel/seccomp/actions_avail", avail, sizeof(avail), avail_length)) {
        return 2;
    }
    if (strcmp(avail, MINIOS_LAB_FS_SECCOMP_ACTIONS_AVAIL_TEXT) != 0) {
        return 2;
    }
    char original[256]{};
    size_t original_length = 0;
    if (!read_status_text("/proc/sys/kernel/seccomp/actions_logged", original, sizeof(original), original_length)) {
        return 3;
    }
    if (strcmp(original, MINIOS_LAB_FS_SECCOMP_ACTIONS_LOGGED_DEFAULT) != 0) {
        return 3;
    }
    if (!write_text_to_path("/proc/sys/kernel/seccomp/actions_logged", MINIOS_LAB_FS_SECCOMP_ACTIONS_LOGGED_SUBSET)) {
        return 4;
    }
    char updated[256]{};
    size_t updated_length = 0;
    if (!read_status_text("/proc/sys/kernel/seccomp/actions_logged", updated, sizeof(updated), updated_length)) {
        return 5;
    }
    if (strcmp(updated, MINIOS_LAB_FS_SECCOMP_ACTIONS_LOGGED_SUBSET) != 0) {
        return 5;
    }
    if (!write_text_to_path_errno("/proc/sys/kernel/seccomp/actions_logged", "unknown\n", EINVAL)) {
        return 6;
    }
    if (!write_text_to_path_errno("/proc/sys/kernel/seccomp/actions_logged", "allow\n", EINVAL)) {
        return 7;
    }
    if (!write_text_to_path("/proc/sys/kernel/seccomp/actions_logged", original)) {
        return 8;
    }
    char restored[256]{};
    size_t restored_length = 0;
    if (!read_status_text("/proc/sys/kernel/seccomp/actions_logged", restored, sizeof(restored), restored_length)) {
        return 9;
    }
    if (strcmp(restored, original) != 0) {
        return 9;
    }
    return 0;
}

int32_t procinfo_seccomp_audit() {
    if (!write_text_to_path("/proc/sys/kernel/seccomp/actions_logged", MINIOS_LAB_FS_SECCOMP_ACTIONS_LOGGED_DEFAULT)) {
        return 1;
    }
    const auto errno_child = fork();
    if (errno_child < 0) {
        return 2;
    }
    if (!errno_child) {
        _exit(procinfo_seccomp_log_child(MINIOS_LAB_FS_SECCOMP_RET_ERRNO | MINIOS_LAB_FS_SECCOMP_LOG_ERRNO_DATA,
                                         MINIOS_LAB_FS_SECCOMP_SYSCALL_GETTID, MINIOS_LAB_FS_SECCOMP_FILTER_FLAG_LOG));
    }
    if (!waited_child_ok(errno_child)) {
        return 3;
    }
    const auto log_child = fork();
    if (log_child < 0) {
        return 4;
    }
    if (!log_child) {
        _exit(procinfo_seccomp_log_child(MINIOS_LAB_FS_SECCOMP_RET_LOG, MINIOS_LAB_FS_SECCOMP_SYSCALL_GETTID, 0));
    }
    if (!waited_child_ok(log_child)) {
        return 5;
    }
    if (access("/proc/seccomp_audit", F_OK) != 0) {
        return errno == ENOENT ? 0 : 6;
    }
    char audit[4096]{};
    size_t audit_length = 0;
    if (!read_status_text("/proc/seccomp_audit", audit, sizeof(audit), audit_length)) {
        return 7;
    }
    if (strstr(audit, "nr=178") == nullptr) {
        return 8;
    }
    if (strstr(audit, "action=0x50000") == nullptr) {
        return 8;
    }
    if (strstr(audit, "data=77") == nullptr) {
        return 8;
    }
    if (strstr(audit, "requested=1") == nullptr) {
        return 8;
    }
    if (strstr(audit, "action=0x7ffc0000") == nullptr) {
        return 8;
    }
    return 0;
}

int32_t procinfo_seccomp_notify_extended();

int32_t procinfo_seccomp_extended() {
    if (procinfo_seccomp_sysctl() != 0) {
        return 1;
    }
    if (procinfo_seccomp_audit() != 0) {
        return 2;
    }
    const struct {
        int32_t (*fn)();
        int32_t code;
    } cases[] = {{procinfo_seccomp_thread_independent_child, 10},
                 {procinfo_seccomp_tsync_child, 11},
                 {procinfo_seccomp_tsync_diverge_child, 12},
                 {procinfo_seccomp_strict_thread_child, 13}};
    for (const auto& entry : cases) {
        const auto child = fork();
        if (child < 0) {
            return entry.code;
        }
        if (!child) {
            _exit(entry.fn());
        }
        if (!waited_child_ok(child)) {
            return entry.code + 20;
        }
    }
    const auto flags_child = fork();
    if (flags_child < 0) {
        return 70;
    }
    if (!flags_child) {
        if (prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0) {
            _exit(1);
        }
        LabSockFilter allow_filter[1] = {{MINIOS_LAB_FS_SECCOMP_RET_K, 0, 0, MINIOS_LAB_FS_SECCOMP_RET_ALLOW}};
        const auto killable =
            install_seccomp_filter_program(allow_filter, 1, MINIOS_LAB_FS_SECCOMP_FILTER_FLAG_WAIT_KILLABLE_RECV);
        if (killable != -1) {
            _exit(2);
        }
        if (errno != EINVAL) {
            _exit(2);
        }
        const auto restart =
            install_seccomp_filter_program(allow_filter, 1, MINIOS_LAB_FS_SECCOMP_FILTER_FLAG_RESTART_BEFORE_RECV);
        if (restart != -1) {
            _exit(6);
        }
        if (errno != EINVAL) {
            _exit(6);
        }
        LabSockFilter deny_filter[4]{};
        auto* program = make_deny_syscall_filter(deny_filter, MINIOS_LAB_FS_SECCOMP_SYSCALL_GETPID,
                                                 MINIOS_LAB_FS_SECCOMP_RET_ERRNO | EPERM);
        if (install_seccomp_filter_program(program, 4, MINIOS_LAB_FS_SECCOMP_FILTER_FLAG_LOG) != 0) {
            _exit(3);
        }
        errno = 0;
        if (syscall(SYS_getpid) != -1 || errno != EPERM) {
            _exit(4);
        }
        if (syscall(SYS_getppid) < 0) {
            _exit(5);
        }
        _exit(0);
    }
    if (!waited_child_ok(flags_child)) {
        return 71;
    }
    const auto notify = procinfo_seccomp_notify_extended();
    if (notify != 0) {
        return 80 + notify;
    }
    return 0;
}

int32_t receive_seccomp_notification(int32_t listener_fd, LabSeccompNotif& request) {
    constexpr int32_t MINIOS_LAB_FS_SECCOMP_NOTIFY_RECV_RETRIES = 8;
    for (int32_t attempt = 0; attempt < MINIOS_LAB_FS_SECCOMP_NOTIFY_RECV_RETRIES; ++attempt) {
        memset(&request, 0, sizeof(request));
        errno = 0;
        const auto result = syscall(SYS_ioctl, listener_fd, MINIOS_LAB_FS_SECCOMP_IOCTL_NOTIF_RECV,
                                    reinterpret_cast<unsigned long>(&request));
        if (result == 0) {
            return 0;
        }
        if (errno != ENOENT) {
            return -1;
        }
    }
    return -1;
}

long install_seccomp_notify_filter_for(unsigned long flags, uint32_t number) {
    LabSockFilter filter[] = {
        {MINIOS_LAB_FS_SECCOMP_LD_W_ABS, 0, 0, MINIOS_LAB_FS_SECCOMP_NR_DATA_OFFSET},
        {MINIOS_LAB_FS_SECCOMP_JMP_JEQ_K, 0, 1, number},
        {MINIOS_LAB_FS_SECCOMP_RET_K, 0, 0, MINIOS_LAB_FS_SECCOMP_RET_USER_NOTIF},
        {MINIOS_LAB_FS_SECCOMP_RET_K, 0, 0, MINIOS_LAB_FS_SECCOMP_RET_ALLOW},
    };
    auto program = make_sock_fprog(filter, 4);
    return syscall(MINIOS_LAB_FS_SECCOMP_SYSCALL_NUMBER, MINIOS_LAB_FS_SECCOMP_OP_FILTER, flags,
                   reinterpret_cast<unsigned long>(&program));
}

long install_seccomp_notify_filter(unsigned long flags) {
    return install_seccomp_notify_filter_for(flags, MINIOS_LAB_FS_SECCOMP_SYSCALL_GETTID);
}

volatile sig_atomic_t g_lab_seccomp_notify_signal = 0;
volatile sig_atomic_t g_lab_seccomp_notify_restart_signals = 0;
volatile sig_atomic_t g_lab_seccomp_notify_restart_signal_fd = -1;
volatile sig_atomic_t g_lab_seccomp_notify_restart_ack_fd = -1;

void lab_seccomp_notify_signal_handler(int32_t signal) {
    (void)signal;
    g_lab_seccomp_notify_signal = 1;
}

void lab_seccomp_notify_restart_handler(int32_t signal) {
    (void)signal;
    g_lab_seccomp_notify_restart_signals = g_lab_seccomp_notify_restart_signals + 1;
    if (g_lab_seccomp_notify_restart_signal_fd >= 0) {
        const char started = 's';
        (void)write(g_lab_seccomp_notify_restart_signal_fd, &started, 1);
    }
    if (g_lab_seccomp_notify_restart_ack_fd >= 0) {
        char ack = 0;
        (void)read(g_lab_seccomp_notify_restart_ack_fd, &ack, 1);
    }
}

bool setup_seccomp_notify_restart_handler(int32_t signal_fd, int32_t ack_fd) {
    g_lab_seccomp_notify_restart_signals = 0;
    g_lab_seccomp_notify_restart_signal_fd = signal_fd;
    g_lab_seccomp_notify_restart_ack_fd = ack_fd;
    struct sigaction action{};
    action.sa_handler = lab_seccomp_notify_restart_handler;
    sigemptyset(&action.sa_mask);
    return sigaction(SIGUSR1, &action, nullptr) == 0;
}

bool acknowledge_seccomp_notify_restart_signal(int32_t signal_fd, int32_t ack_fd) {
    char started = 0;
    if (read(signal_fd, &started, 1) != 1) {
        return false;
    }
    if (started != 's') {
        return false;
    }
    const char ack = 'a';
    return write(ack_fd, &ack, 1) == 1;
}

int32_t procinfo_seccomp_notify_value_child(int32_t listener_fd, int64_t expected, int32_t expected_errno,
                                            long argument) {
    close(listener_fd);
    errno = 0;
    const auto result = syscall(SYS_gettid, argument);
    if (expected_errno) {
        if (result != -1) {
            return 1;
        }
        return errno == expected_errno ? 0 : 2;
    }
    return result == expected ? 0 : 3;
}

int32_t procinfo_seccomp_notify_continue_child(int32_t listener_fd) {
    close(listener_fd);
    const auto tid = syscall(SYS_gettid, MINIOS_LAB_FS_SECCOMP_NOTIFY_CONTINUE_ARG);
    const auto pid = syscall(SYS_getpid);
    if (tid <= 0) {
        return 1;
    }
    return tid == pid ? 0 : 2;
}

int32_t procinfo_seccomp_notify_signal_child(int32_t listener_fd, int32_t sync_fd, int64_t expected_value) {
    close(listener_fd);
    g_lab_seccomp_notify_signal = 0;
    struct sigaction action{};
    action.sa_handler = lab_seccomp_notify_signal_handler;
    sigemptyset(&action.sa_mask);
    if (sigaction(SIGUSR1, &action, nullptr) != 0) {
        return 1;
    }
    if (sync_fd >= 0) {
        const char byte = 'x';
        if (write(sync_fd, &byte, 1) != 1) {
            return 2;
        }
    }
    errno = 0;
    const auto result = syscall(SYS_gettid, 0x1234UL);
    if (expected_value) {
        if (result != expected_value) {
            return 3;
        }
        return g_lab_seccomp_notify_signal == 1 ? 0 : 4;
    }
    if (result != -1) {
        return 5;
    }
    if (errno != EINTR) {
        return 6;
    }
    return g_lab_seccomp_notify_signal == 1 ? 0 : 7;
}

int32_t procinfo_seccomp_notify_basic_child() {
    if (prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0) {
        return 1;
    }
    const auto listener = install_seccomp_notify_filter(MINIOS_LAB_FS_SECCOMP_FILTER_FLAG_NEW_LISTENER);
    if (listener < 0) {
        return 2;
    }
    const auto listener_fd = static_cast<int32_t>(listener);
    if ((fcntl(listener_fd, F_GETFD) & FD_CLOEXEC) == 0) {
        return 3;
    }
    errno = 0;
    const auto duplicate = install_seccomp_notify_filter(MINIOS_LAB_FS_SECCOMP_FILTER_FLAG_NEW_LISTENER);
    if (duplicate != -1) {
        return 4;
    }
    if (errno != EBUSY) {
        return 5;
    }
    errno = 0;
    const auto bad_flags = syscall(SYS_ioctl, listener_fd, MINIOS_LAB_FS_SECCOMP_IOCTL_NOTIF_SET_FLAGS,
                                   static_cast<unsigned long>(MINIOS_LAB_FS_SECCOMP_IOCTL_NOTIF_BAD_FLAGS));
    if (bad_flags != -1) {
        return 6;
    }
    if (errno != EINVAL) {
        return 7;
    }
    if (syscall(SYS_ioctl, listener_fd, MINIOS_LAB_FS_SECCOMP_IOCTL_NOTIF_SET_FLAGS,
                static_cast<unsigned long>(MINIOS_LAB_FS_SECCOMP_USER_NOTIF_FD_SYNC_WAKE_UP)) != 0) {
        return 8;
    }
    if (syscall(SYS_ioctl, listener_fd, MINIOS_LAB_FS_SECCOMP_IOCTL_NOTIF_SET_FLAGS, 0) != 0) {
        return 8;
    }
    if (syscall(SYS_ioctl, listener_fd, MINIOS_LAB_FS_SECCOMP_IOCTL_NOTIF_SET_FLAGS,
                static_cast<unsigned long>(MINIOS_LAB_FS_SECCOMP_USER_NOTIF_FD_SYNC_WAKE_UP)) != 0) {
        return 8;
    }
    LabSeccompNotif request{};
    memset(&request, 0x55, sizeof(request));
    errno = 0;
    const auto nonzero_receive = syscall(SYS_ioctl, listener_fd, MINIOS_LAB_FS_SECCOMP_IOCTL_NOTIF_RECV,
                                         reinterpret_cast<unsigned long>(&request));
    if (nonzero_receive != -1) {
        return 9;
    }
    if (errno != EINVAL) {
        return 10;
    }
    const auto value_child = fork();
    if (value_child < 0) {
        return 11;
    }
    if (!value_child) {
        _exit(procinfo_seccomp_notify_value_child(listener_fd, MINIOS_LAB_FS_SECCOMP_NOTIFY_VALUE, 0,
                                                  MINIOS_LAB_FS_SECCOMP_NOTIFY_GETTID_ARG));
    }
    if (receive_seccomp_notification(listener_fd, request) != 0) {
        return 12;
    }
    if (request.id == 0 || request.flags != 0) {
        return 13;
    }
    if (request.pid != static_cast<uint32_t>(value_child)) {
        return 14;
    }
    if (request.data.nr != static_cast<int32_t>(MINIOS_LAB_FS_SECCOMP_SYSCALL_GETTID)) {
        return 15;
    }
    if (request.data.arch != MINIOS_LAB_FS_SECCOMP_AUDIT_ARCH_RISCV64) {
        return 16;
    }
    if (request.data.args[0] != MINIOS_LAB_FS_SECCOMP_NOTIFY_GETTID_ARG) {
        return 17;
    }
    if (request.data.instruction_pointer == 0) {
        return 18;
    }
    auto request_id = request.id;
    if (syscall(SYS_ioctl, listener_fd, MINIOS_LAB_FS_SECCOMP_IOCTL_NOTIF_ID_VALID,
                reinterpret_cast<unsigned long>(&request_id)) != 0) {
        return 19;
    }
    LabSeccompNotifResp response{};
    response.id = request.id;
    response.flags = MINIOS_LAB_FS_SECCOMP_IOCTL_NOTIF_INVALID_SEND_FLAG;
    errno = 0;
    const auto bad_response = syscall(SYS_ioctl, listener_fd, MINIOS_LAB_FS_SECCOMP_IOCTL_NOTIF_SEND,
                                      reinterpret_cast<unsigned long>(&response));
    if (bad_response != -1) {
        return 20;
    }
    if (errno != EINVAL) {
        return 21;
    }
    response.flags = MINIOS_LAB_FS_SECCOMP_USER_NOTIF_FLAG_CONTINUE;
    response.val = 1;
    errno = 0;
    const auto invalid_continue = syscall(SYS_ioctl, listener_fd, MINIOS_LAB_FS_SECCOMP_IOCTL_NOTIF_SEND,
                                          reinterpret_cast<unsigned long>(&response));
    if (invalid_continue != -1) {
        return 22;
    }
    if (errno != EINVAL) {
        return 23;
    }
    response = {};
    response.id = request.id;
    response.val = MINIOS_LAB_FS_SECCOMP_NOTIFY_VALUE;
    if (syscall(SYS_ioctl, listener_fd, MINIOS_LAB_FS_SECCOMP_IOCTL_NOTIF_SEND,
                reinterpret_cast<unsigned long>(&response)) != 0) {
        return 24;
    }
    if (!waited_child_ok(value_child)) {
        return 25;
    }
    errno = 0;
    const auto expired_id = syscall(SYS_ioctl, listener_fd, MINIOS_LAB_FS_SECCOMP_IOCTL_NOTIF_ID_VALID,
                                    reinterpret_cast<unsigned long>(&request_id));
    if (expired_id != -1) {
        return 26;
    }
    if (errno != ENOENT) {
        return 27;
    }
    const auto error_child = fork();
    if (error_child < 0) {
        return 28;
    }
    if (!error_child) {
        _exit(procinfo_seccomp_notify_value_child(listener_fd, 0, EPERM, 0));
    }
    if (receive_seccomp_notification(listener_fd, request) != 0) {
        return 29;
    }
    response = {};
    response.id = request.id;
    response.error = -EPERM;
    if (syscall(SYS_ioctl, listener_fd, MINIOS_LAB_FS_SECCOMP_IOCTL_NOTIF_SEND,
                reinterpret_cast<unsigned long>(&response)) != 0) {
        return 30;
    }
    if (!waited_child_ok(error_child)) {
        return 31;
    }
    const auto continue_child = fork();
    if (continue_child < 0) {
        return 32;
    }
    if (!continue_child) {
        _exit(procinfo_seccomp_notify_continue_child(listener_fd));
    }
    if (receive_seccomp_notification(listener_fd, request) != 0) {
        return 33;
    }
    if (request.data.args[0] != MINIOS_LAB_FS_SECCOMP_NOTIFY_CONTINUE_ARG) {
        return 34;
    }
    response = {};
    response.id = request.id;
    response.flags = MINIOS_LAB_FS_SECCOMP_USER_NOTIF_FLAG_CONTINUE;
    if (syscall(SYS_ioctl, listener_fd, MINIOS_LAB_FS_SECCOMP_IOCTL_NOTIF_SEND,
                reinterpret_cast<unsigned long>(&response)) != 0) {
        return 35;
    }
    if (!waited_child_ok(continue_child)) {
        return 36;
    }
    int32_t sync_pipe[2]{};
    if (pipe(sync_pipe) != 0) {
        return 37;
    }
    const auto interrupt_child = fork();
    if (interrupt_child < 0) {
        return 38;
    }
    if (!interrupt_child) {
        close(sync_pipe[0]);
        _exit(procinfo_seccomp_notify_signal_child(listener_fd, sync_pipe[1], 0));
    }
    close(sync_pipe[1]);
    char sync_byte = 0;
    if (read(sync_pipe[0], &sync_byte, 1) != 1) {
        return 39;
    }
    close(sync_pipe[0]);
    wait_monotonic_ns(MINIOS_LAB_FS_SECCOMP_NOTIFY_BLOCK_NS);
    if (kill(interrupt_child, SIGUSR1) != 0) {
        return 40;
    }
    if (!waited_child_ok(interrupt_child)) {
        return 41;
    }
    const auto close_child = fork();
    if (close_child < 0) {
        return 42;
    }
    if (!close_child) {
        _exit(procinfo_seccomp_notify_value_child(listener_fd, 0, ENOSYS, 0));
    }
    if (receive_seccomp_notification(listener_fd, request) != 0) {
        return 43;
    }
    close(listener_fd);
    if (!waited_child_ok(close_child)) {
        return 44;
    }
    return 0;
}

int32_t procinfo_seccomp_notify_killable_child() {
    if (prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0) {
        return 1;
    }
    const auto listener = install_seccomp_notify_filter(MINIOS_LAB_FS_SECCOMP_FILTER_FLAG_NEW_LISTENER |
                                                        MINIOS_LAB_FS_SECCOMP_FILTER_FLAG_WAIT_KILLABLE_RECV);
    if (listener < 0) {
        return 2;
    }
    const auto listener_fd = static_cast<int32_t>(listener);
    const auto ignored_child = fork();
    if (ignored_child < 0) {
        return 3;
    }
    if (!ignored_child) {
        _exit(procinfo_seccomp_notify_signal_child(listener_fd, -1, MINIOS_LAB_FS_SECCOMP_NOTIFY_ERROR_VALUE));
    }
    LabSeccompNotif request{};
    if (receive_seccomp_notification(listener_fd, request) != 0) {
        return 4;
    }
    if (kill(ignored_child, SIGUSR1) != 0) {
        return 5;
    }
    wait_monotonic_ns(MINIOS_LAB_FS_SECCOMP_NOTIFY_BLOCK_NS);
    int32_t status = 0;
    const auto observed = waitpid(ignored_child, &status, WNOHANG);
    if (observed != 0) {
        return 6;
    }
    LabSeccompNotifResp response{};
    response.id = request.id;
    response.val = MINIOS_LAB_FS_SECCOMP_NOTIFY_ERROR_VALUE;
    if (syscall(SYS_ioctl, listener_fd, MINIOS_LAB_FS_SECCOMP_IOCTL_NOTIF_SEND,
                reinterpret_cast<unsigned long>(&response)) != 0) {
        return 7;
    }
    if (!waited_child_ok(ignored_child)) {
        return 8;
    }
    int32_t sync_pipe[2]{};
    if (pipe(sync_pipe) != 0) {
        return 9;
    }
    const auto early_child = fork();
    if (early_child < 0) {
        return 10;
    }
    if (!early_child) {
        close(sync_pipe[0]);
        _exit(procinfo_seccomp_notify_signal_child(listener_fd, sync_pipe[1], 0));
    }
    close(sync_pipe[1]);
    char sync_byte = 0;
    if (read(sync_pipe[0], &sync_byte, 1) != 1) {
        return 11;
    }
    close(sync_pipe[0]);
    wait_monotonic_ns(MINIOS_LAB_FS_SECCOMP_NOTIFY_BLOCK_NS);
    if (kill(early_child, SIGUSR1) != 0) {
        return 12;
    }
    if (!waited_child_ok(early_child)) {
        return 13;
    }
    close(listener_fd);
    return 0;
}

int32_t procinfo_seccomp_notify_restart_continue_child(int32_t listener_fd, int32_t ready_fd, int32_t ack_fd,
                                                       int32_t expected_signals, long argument) {
    close(listener_fd);
    if (!setup_seccomp_notify_restart_handler(ready_fd, ack_fd)) {
        return 1;
    }
    const char ready = 'r';
    if (write(ready_fd, &ready, 1) != 1) {
        return 2;
    }
    errno = 0;
    const auto result = syscall(SYS_gettid, argument);
    if (result <= 0) {
        return 3;
    }
    if (result != getpid()) {
        return 4;
    }
    if (g_lab_seccomp_notify_restart_signals != expected_signals) {
        return 5;
    }
    return 0;
}

int32_t procinfo_seccomp_notify_restart_error_child(int32_t listener_fd, int32_t ready_fd, int32_t ack_fd,
                                                    int32_t expected_errno) {
    close(listener_fd);
    if (!setup_seccomp_notify_restart_handler(ready_fd, ack_fd)) {
        return 1;
    }
    const char ready = 'e';
    if (write(ready_fd, &ready, 1) != 1) {
        return 2;
    }
    errno = 0;
    const auto result = syscall(SYS_gettid, MINIOS_LAB_FS_SECCOMP_NOTIFY_RESTART_ARG);
    if (result != -1) {
        return 3;
    }
    if (errno != expected_errno) {
        return 4;
    }
    if (g_lab_seccomp_notify_restart_signals != 1) {
        return 5;
    }
    return 0;
}

int32_t procinfo_seccomp_notify_restart_fatal_child(int32_t listener_fd, int32_t ready_fd) {
    close(listener_fd);
    const char ready = 'f';
    if (write(ready_fd, &ready, 1) != 1) {
        return 1;
    }
    (void)syscall(SYS_gettid, MINIOS_LAB_FS_SECCOMP_NOTIFY_RESTART_ARG);
    return 0;
}

int32_t procinfo_seccomp_notify_restart_close_child(int32_t ready_fd, int32_t control_fd) {
    const auto target = open("/dev/null", O_RDONLY);
    if (target < 0) {
        return 1;
    }
    if (!setup_seccomp_notify_restart_handler(ready_fd, control_fd)) {
        return 2;
    }
    const auto listener = install_seccomp_notify_filter_for(MINIOS_LAB_FS_SECCOMP_FILTER_FLAG_NEW_LISTENER |
                                                                MINIOS_LAB_FS_SECCOMP_FILTER_FLAG_RESTART_BEFORE_RECV,
                                                            MINIOS_LAB_FS_SECCOMP_SYSCALL_CLOSE);
    if (listener < 0) {
        return 3;
    }
    int32_t descriptors[2] = {static_cast<int32_t>(listener), static_cast<int32_t>(target)};
    if (write(ready_fd, descriptors, sizeof(descriptors)) != static_cast<ssize_t>(sizeof(descriptors))) {
        return 4;
    }
    char start = 0;
    if (read(control_fd, &start, 1) != 1) {
        return 5;
    }
    errno = 0;
    if (close(static_cast<int32_t>(target)) != 0) {
        return 6;
    }
    errno = 0;
    if (fcntl(static_cast<int32_t>(target), F_GETFD) != -1 || errno != EBADF) {
        return 7;
    }
    if (g_lab_seccomp_notify_restart_signals != 1) {
        return 8;
    }
    return 0;
}

int32_t procinfo_seccomp_notify_restart_before_receive_case() {
    if (prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0) {
        return 1;
    }
    const auto listener = install_seccomp_notify_filter_for(MINIOS_LAB_FS_SECCOMP_FILTER_FLAG_NEW_LISTENER |
                                                                MINIOS_LAB_FS_SECCOMP_FILTER_FLAG_RESTART_BEFORE_RECV,
                                                            MINIOS_LAB_FS_SECCOMP_SYSCALL_GETTID);
    if (listener < 0) {
        return 2;
    }
    const auto listener_fd = static_cast<int32_t>(listener);
    LabSeccompNotif request{};
    LabSeccompNotifResp response{};

    int32_t sync_pipe[2]{};
    int32_t sync_ack[2]{};
    if (pipe(sync_pipe) != 0) {
        return 3;
    }
    if (pipe(sync_ack) != 0) {
        close(sync_pipe[0]);
        close(sync_pipe[1]);
        return 3;
    }
    const auto restart_child = fork();
    if (restart_child < 0) {
        close(sync_pipe[0]);
        close(sync_pipe[1]);
        close(sync_ack[0]);
        close(sync_ack[1]);
        return 4;
    }
    if (!restart_child) {
        close(sync_pipe[0]);
        close(sync_ack[1]);
        _exit(procinfo_seccomp_notify_restart_continue_child(listener_fd, sync_pipe[1], sync_ack[0],
                                                             MINIOS_LAB_FS_SECCOMP_NOTIFY_RESTART_REPEATS,
                                                             MINIOS_LAB_FS_SECCOMP_NOTIFY_RESTART_ARG));
    }
    close(sync_pipe[1]);
    close(sync_ack[0]);
    char byte = 0;
    if (read(sync_pipe[0], &byte, 1) != 1) {
        close(sync_pipe[0]);
        close(sync_ack[1]);
        return 5;
    }
    wait_monotonic_ns(MINIOS_LAB_FS_SECCOMP_NOTIFY_BLOCK_NS);
    for (int32_t i = 0; i < MINIOS_LAB_FS_SECCOMP_NOTIFY_RESTART_REPEATS; ++i) {
        if (kill(restart_child, SIGUSR1) != 0) {
            close(sync_pipe[0]);
            close(sync_ack[1]);
            return 6;
        }
        if (!acknowledge_seccomp_notify_restart_signal(sync_pipe[0], sync_ack[1])) {
            close(sync_pipe[0]);
            close(sync_ack[1]);
            return 6;
        }
        wait_monotonic_ns(MINIOS_LAB_FS_SECCOMP_NOTIFY_BLOCK_NS);
    }
    close(sync_pipe[0]);
    close(sync_ack[1]);
    if (receive_seccomp_notification(listener_fd, request) != 0) {
        return 7;
    }
    if (request.pid != static_cast<uint32_t>(restart_child)) {
        return 8;
    }
    if (request.data.nr != static_cast<int32_t>(MINIOS_LAB_FS_SECCOMP_SYSCALL_GETTID)) {
        return 8;
    }
    if (request.data.args[0] != MINIOS_LAB_FS_SECCOMP_NOTIFY_RESTART_ARG) {
        return 8;
    }
    response = {};
    response.id = request.id;
    response.flags = MINIOS_LAB_FS_SECCOMP_USER_NOTIF_FLAG_CONTINUE;
    if (syscall(SYS_ioctl, listener_fd, MINIOS_LAB_FS_SECCOMP_IOCTL_NOTIF_SEND,
                reinterpret_cast<unsigned long>(&response)) != 0) {
        return 9;
    }
    if (!waited_child_ok(restart_child)) {
        return 10;
    }

    int32_t failed_pipe[2]{};
    int32_t failed_ack[2]{};
    if (pipe(failed_pipe) != 0) {
        return 11;
    }
    if (pipe(failed_ack) != 0) {
        close(failed_pipe[0]);
        close(failed_pipe[1]);
        return 11;
    }
    auto* const readonly = mmap(nullptr, MINIOS_LAB_FS_SECCOMP_NOTIFY_RESTART_PAGE_BYTES, PROT_READ | PROT_WRITE,
                                MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (readonly == MAP_FAILED) {
        close(failed_pipe[0]);
        close(failed_pipe[1]);
        close(failed_ack[0]);
        close(failed_ack[1]);
        return 12;
    }
    if (mprotect(readonly, MINIOS_LAB_FS_SECCOMP_NOTIFY_RESTART_PAGE_BYTES, PROT_READ) != 0) {
        (void)munmap(readonly, MINIOS_LAB_FS_SECCOMP_NOTIFY_RESTART_PAGE_BYTES);
        close(failed_pipe[0]);
        close(failed_pipe[1]);
        close(failed_ack[0]);
        close(failed_ack[1]);
        return 13;
    }
    const auto failed_child = fork();
    if (failed_child < 0) {
        (void)munmap(readonly, MINIOS_LAB_FS_SECCOMP_NOTIFY_RESTART_PAGE_BYTES);
        close(failed_pipe[0]);
        close(failed_pipe[1]);
        close(failed_ack[0]);
        close(failed_ack[1]);
        return 14;
    }
    if (!failed_child) {
        close(failed_pipe[0]);
        close(failed_ack[1]);
        _exit(procinfo_seccomp_notify_restart_error_child(listener_fd, failed_pipe[1], failed_ack[0], EAGAIN));
    }
    close(failed_pipe[1]);
    close(failed_ack[0]);
    if (read(failed_pipe[0], &byte, 1) != 1) {
        close(failed_pipe[0]);
        close(failed_ack[1]);
        (void)munmap(readonly, MINIOS_LAB_FS_SECCOMP_NOTIFY_RESTART_PAGE_BYTES);
        return 15;
    }
    wait_monotonic_ns(MINIOS_LAB_FS_SECCOMP_NOTIFY_BLOCK_NS);
    errno = 0;
    const auto failed_receive = syscall(SYS_ioctl, listener_fd, MINIOS_LAB_FS_SECCOMP_IOCTL_NOTIF_RECV,
                                        reinterpret_cast<unsigned long>(readonly));
    const auto failed_errno = errno;
    (void)munmap(readonly, MINIOS_LAB_FS_SECCOMP_NOTIFY_RESTART_PAGE_BYTES);
    if (failed_receive != -1 || failed_errno != EFAULT) {
        close(failed_pipe[0]);
        close(failed_ack[1]);
        return 16;
    }
    if (kill(failed_child, SIGUSR1) != 0) {
        close(failed_pipe[0]);
        close(failed_ack[1]);
        return 17;
    }
    if (!acknowledge_seccomp_notify_restart_signal(failed_pipe[0], failed_ack[1])) {
        close(failed_pipe[0]);
        close(failed_ack[1]);
        return 17;
    }
    close(failed_pipe[0]);
    close(failed_ack[1]);
    if (receive_seccomp_notification(listener_fd, request) != 0) {
        return 18;
    }
    if (request.pid != static_cast<uint32_t>(failed_child)) {
        return 19;
    }
    if (request.data.nr != static_cast<int32_t>(MINIOS_LAB_FS_SECCOMP_SYSCALL_GETTID)) {
        return 19;
    }
    if (request.data.args[0] != MINIOS_LAB_FS_SECCOMP_NOTIFY_RESTART_ARG) {
        return 19;
    }
    response = {};
    response.id = request.id;
    response.error = -EAGAIN;
    if (syscall(SYS_ioctl, listener_fd, MINIOS_LAB_FS_SECCOMP_IOCTL_NOTIF_SEND,
                reinterpret_cast<unsigned long>(&response)) != 0) {
        return 20;
    }
    if (!waited_child_ok(failed_child)) {
        return 21;
    }

    int32_t after_pipe[2]{};
    if (pipe(after_pipe) != 0) {
        return 22;
    }
    const auto after_child = fork();
    if (after_child < 0) {
        return 23;
    }
    if (!after_child) {
        close(after_pipe[0]);
        _exit(procinfo_seccomp_notify_signal_child(listener_fd, after_pipe[1], 0));
    }
    close(after_pipe[1]);
    if (read(after_pipe[0], &byte, 1) != 1) {
        close(after_pipe[0]);
        return 24;
    }
    close(after_pipe[0]);
    wait_monotonic_ns(MINIOS_LAB_FS_SECCOMP_NOTIFY_BLOCK_NS);
    if (receive_seccomp_notification(listener_fd, request) != 0) {
        return 25;
    }
    auto after_id = request.id;
    if (kill(after_child, SIGUSR1) != 0) {
        return 26;
    }
    if (!waited_child_ok(after_child)) {
        return 27;
    }
    errno = 0;
    const auto after_valid = syscall(SYS_ioctl, listener_fd, MINIOS_LAB_FS_SECCOMP_IOCTL_NOTIF_ID_VALID,
                                     reinterpret_cast<unsigned long>(&after_id));
    if (after_valid != -1 || errno != ENOENT) {
        return 28;
    }

    int32_t fatal_pipe[2]{};
    if (pipe(fatal_pipe) != 0) {
        return 29;
    }
    const auto fatal_child = fork();
    if (fatal_child < 0) {
        return 30;
    }
    if (!fatal_child) {
        close(fatal_pipe[0]);
        _exit(procinfo_seccomp_notify_restart_fatal_child(listener_fd, fatal_pipe[1]));
    }
    close(fatal_pipe[1]);
    if (read(fatal_pipe[0], &byte, 1) != 1) {
        close(fatal_pipe[0]);
        return 31;
    }
    close(fatal_pipe[0]);
    wait_monotonic_ns(MINIOS_LAB_FS_SECCOMP_NOTIFY_BLOCK_NS);
    if (kill(fatal_child, SIGKILL) != 0) {
        return 32;
    }
    int32_t status = 0;
    if (waitpid(fatal_child, &status, 0) != fatal_child) {
        return 33;
    }
    if (!WIFSIGNALED(status) || WTERMSIG(status) != SIGKILL) {
        return 34;
    }
    close(listener_fd);
    return 0;
}

int32_t procinfo_seccomp_notify_restart_killable_case() {
    if (prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0) {
        return 1;
    }
    const auto listener = install_seccomp_notify_filter_for(MINIOS_LAB_FS_SECCOMP_FILTER_FLAG_NEW_LISTENER |
                                                                MINIOS_LAB_FS_SECCOMP_FILTER_FLAG_WAIT_KILLABLE_RECV |
                                                                MINIOS_LAB_FS_SECCOMP_FILTER_FLAG_RESTART_BEFORE_RECV,
                                                            MINIOS_LAB_FS_SECCOMP_SYSCALL_GETTID);
    if (listener < 0) {
        return 2;
    }
    const auto listener_fd = static_cast<int32_t>(listener);
    LabSeccompNotif request{};
    LabSeccompNotifResp response{};

    int32_t early_pipe[2]{};
    int32_t early_ack[2]{};
    if (pipe(early_pipe) != 0) {
        return 3;
    }
    if (pipe(early_ack) != 0) {
        close(early_pipe[0]);
        close(early_pipe[1]);
        return 3;
    }
    const auto early_child = fork();
    if (early_child < 0) {
        close(early_pipe[0]);
        close(early_pipe[1]);
        close(early_ack[0]);
        close(early_ack[1]);
        return 4;
    }
    if (!early_child) {
        close(early_pipe[0]);
        close(early_ack[1]);
        _exit(procinfo_seccomp_notify_restart_continue_child(listener_fd, early_pipe[1], early_ack[0], 1,
                                                             MINIOS_LAB_FS_SECCOMP_NOTIFY_RESTART_ARG));
    }
    close(early_pipe[1]);
    close(early_ack[0]);
    char byte = 0;
    if (read(early_pipe[0], &byte, 1) != 1) {
        close(early_pipe[0]);
        close(early_ack[1]);
        return 5;
    }
    wait_monotonic_ns(MINIOS_LAB_FS_SECCOMP_NOTIFY_BLOCK_NS);
    if (kill(early_child, SIGUSR1) != 0) {
        close(early_pipe[0]);
        close(early_ack[1]);
        return 6;
    }
    if (!acknowledge_seccomp_notify_restart_signal(early_pipe[0], early_ack[1])) {
        close(early_pipe[0]);
        close(early_ack[1]);
        return 6;
    }
    close(early_pipe[0]);
    close(early_ack[1]);
    if (receive_seccomp_notification(listener_fd, request) != 0) {
        return 7;
    }
    if (request.pid != static_cast<uint32_t>(early_child)) {
        return 8;
    }
    if (request.data.args[0] != MINIOS_LAB_FS_SECCOMP_NOTIFY_RESTART_ARG) {
        return 8;
    }
    response = {};
    response.id = request.id;
    response.flags = MINIOS_LAB_FS_SECCOMP_USER_NOTIF_FLAG_CONTINUE;
    if (syscall(SYS_ioctl, listener_fd, MINIOS_LAB_FS_SECCOMP_IOCTL_NOTIF_SEND,
                reinterpret_cast<unsigned long>(&response)) != 0) {
        return 9;
    }
    if (!waited_child_ok(early_child)) {
        return 10;
    }

    int32_t late_pipe[2]{};
    if (pipe(late_pipe) != 0) {
        return 11;
    }
    const auto late_child = fork();
    if (late_child < 0) {
        return 12;
    }
    if (!late_child) {
        close(late_pipe[0]);
        _exit(
            procinfo_seccomp_notify_signal_child(listener_fd, late_pipe[1], MINIOS_LAB_FS_SECCOMP_NOTIFY_ERROR_VALUE));
    }
    close(late_pipe[1]);
    if (read(late_pipe[0], &byte, 1) != 1) {
        close(late_pipe[0]);
        return 13;
    }
    close(late_pipe[0]);
    wait_monotonic_ns(MINIOS_LAB_FS_SECCOMP_NOTIFY_BLOCK_NS);
    if (receive_seccomp_notification(listener_fd, request) != 0) {
        return 14;
    }
    if (kill(late_child, SIGUSR1) != 0) {
        return 15;
    }
    wait_monotonic_ns(MINIOS_LAB_FS_SECCOMP_NOTIFY_BLOCK_NS);
    int32_t status = 0;
    if (waitpid(late_child, &status, WNOHANG) != 0) {
        return 16;
    }
    response = {};
    response.id = request.id;
    response.val = MINIOS_LAB_FS_SECCOMP_NOTIFY_ERROR_VALUE;
    if (syscall(SYS_ioctl, listener_fd, MINIOS_LAB_FS_SECCOMP_IOCTL_NOTIF_SEND,
                reinterpret_cast<unsigned long>(&response)) != 0) {
        return 17;
    }
    if (!waited_child_ok(late_child)) {
        return 18;
    }
    close(listener_fd);
    return 0;
}

int32_t procinfo_seccomp_notify_restart_close_case() {
    int32_t ready_pipe[2]{};
    int32_t start_pipe[2]{};
    if (pipe(ready_pipe) != 0) {
        return 1;
    }
    if (pipe(start_pipe) != 0) {
        close(ready_pipe[0]);
        close(ready_pipe[1]);
        return 2;
    }
    const auto child = fork();
    if (child < 0) {
        close(ready_pipe[0]);
        close(ready_pipe[1]);
        close(start_pipe[0]);
        close(start_pipe[1]);
        return 3;
    }
    if (!child) {
        close(ready_pipe[0]);
        close(start_pipe[1]);
        _exit(procinfo_seccomp_notify_restart_close_child(ready_pipe[1], start_pipe[0]));
    }
    close(ready_pipe[1]);
    close(start_pipe[0]);
    int32_t descriptors[2]{};
    if (!read_exact_fd(ready_pipe[0], descriptors, sizeof(descriptors))) {
        close(ready_pipe[0]);
        close(start_pipe[1]);
        return 4;
    }
    const auto pidfd = syscall(SYS_pidfd_open, child, 0);
    if (pidfd < 0) {
        close(ready_pipe[0]);
        close(start_pipe[1]);
        return 5;
    }
    const auto listener = syscall(SYS_pidfd_getfd, static_cast<int32_t>(pidfd), descriptors[0], 0);
    close(static_cast<int32_t>(pidfd));
    if (listener < 0) {
        close(ready_pipe[0]);
        close(start_pipe[1]);
        return 6;
    }
    const auto listener_fd = static_cast<int32_t>(listener);
    const char start = 'g';
    if (write(start_pipe[1], &start, 1) != 1) {
        close(ready_pipe[0]);
        close(start_pipe[1]);
        close(listener_fd);
        return 7;
    }
    wait_monotonic_ns(MINIOS_LAB_FS_SECCOMP_NOTIFY_BLOCK_NS);
    if (kill(child, SIGUSR1) != 0) {
        close(ready_pipe[0]);
        close(start_pipe[1]);
        close(listener_fd);
        return 8;
    }
    if (!acknowledge_seccomp_notify_restart_signal(ready_pipe[0], start_pipe[1])) {
        close(ready_pipe[0]);
        close(start_pipe[1]);
        close(listener_fd);
        return 8;
    }
    close(ready_pipe[0]);
    close(start_pipe[1]);
    LabSeccompNotif request{};
    if (receive_seccomp_notification(listener_fd, request) != 0) {
        close(listener_fd);
        return 9;
    }
    if (request.pid != static_cast<uint32_t>(child)) {
        close(listener_fd);
        return 10;
    }
    if (request.data.nr != static_cast<int32_t>(MINIOS_LAB_FS_SECCOMP_SYSCALL_CLOSE)) {
        close(listener_fd);
        return 10;
    }
    if (request.data.args[0] != static_cast<uint64_t>(descriptors[1])) {
        close(listener_fd);
        return 10;
    }
    LabSeccompNotifResp response{};
    response.id = request.id;
    response.flags = MINIOS_LAB_FS_SECCOMP_USER_NOTIF_FLAG_CONTINUE;
    if (syscall(SYS_ioctl, listener_fd, MINIOS_LAB_FS_SECCOMP_IOCTL_NOTIF_SEND,
                reinterpret_cast<unsigned long>(&response)) != 0) {
        close(listener_fd);
        return 11;
    }
    if (!waited_child_ok(child)) {
        close(listener_fd);
        return 12;
    }
    close(listener_fd);
    return 0;
}

int32_t procinfo_seccomp_notify_restart_before_recv() {
    if (!running_minios()) {
        return 0;
    }
    const struct {
        int32_t (*fn)();
        int32_t code;
    } cases[] = {
        {procinfo_seccomp_notify_restart_before_receive_case, 1},
        {procinfo_seccomp_notify_restart_killable_case, 2},
        {procinfo_seccomp_notify_restart_close_case, 3},
    };
    for (const auto& entry : cases) {
        const auto child = fork();
        if (child < 0) {
            return entry.code;
        }
        if (!child) {
            _exit(entry.fn());
        }
        if (!waited_child_ok(child)) {
            return entry.code;
        }
    }
    return 0;
}

int32_t procinfo_seccomp_notify_addfd_target_child(int32_t listener_fd, int32_t expected_fd, int32_t expect_cloexec) {
    close(listener_fd);
    if (expected_fd >= 0) {
        const auto dummy = open("/dev/null", O_RDONLY);
        if (dummy < 0) {
            return 1;
        }
        if (dup2(dummy, expected_fd) != expected_fd) {
            close(dummy);
            return 2;
        }
        if (dummy != expected_fd) {
            close(dummy);
        }
    }
    errno = 0;
    const auto fd = syscall(SYS_gettid, 0);
    if (fd < 0) {
        return 3;
    }
    if (expected_fd >= 0 && fd != expected_fd) {
        return 4;
    }
    char buffer[64]{};
    const auto count = read(static_cast<int32_t>(fd), buffer, sizeof(buffer) - 1);
    if (count != static_cast<ssize_t>(strlen(MINIOS_LAB_FS_SECCOMP_ADDFD_TEXT))) {
        return 5;
    }
    if (strcmp(buffer, MINIOS_LAB_FS_SECCOMP_ADDFD_TEXT) != 0) {
        return 6;
    }
    const auto fd_flags = fcntl(static_cast<int32_t>(fd), F_GETFD);
    if (fd_flags < 0) {
        return 7;
    }
    const auto cloexec = (fd_flags & FD_CLOEXEC) != 0;
    if (cloexec != (expect_cloexec != 0)) {
        return 8;
    }
    return 0;
}

bool seccomp_addfd_errno_equal(long result, int32_t wanted) {
    if (result != -1) {
        return false;
    }
    return errno == wanted;
}

int32_t procinfo_seccomp_notify_addfd_scenario() {
    if (prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0) {
        return 1;
    }
    const auto listener = install_seccomp_notify_filter(MINIOS_LAB_FS_SECCOMP_FILTER_FLAG_NEW_LISTENER);
    if (listener < 0) {
        return 2;
    }
    const auto listener_fd = static_cast<int32_t>(listener);
    const auto addfd_setup = open(MINIOS_LAB_FS_SECCOMP_ADDFD_PATH, O_CREAT | O_WRONLY | O_TRUNC, 0600);
    if (addfd_setup < 0) {
        return 3;
    }
    const auto addfd_setup_ok = write_text(addfd_setup, MINIOS_LAB_FS_SECCOMP_ADDFD_TEXT);
    close(addfd_setup);
    if (!addfd_setup_ok) {
        return 3;
    }
    LabSeccompNotif request{};
    LabSeccompNotifAddFd addfd{};
    LabSeccompNotifResp response{};

    // flags=0: allocate lowest fd, then reply separately with the installed number.
    const auto first_child = fork();
    if (first_child < 0) {
        return 4;
    }
    if (!first_child) {
        _exit(procinfo_seccomp_notify_addfd_target_child(listener_fd, -1, 0));
    }
    if (receive_seccomp_notification(listener_fd, request) != 0) {
        return 5;
    }
    const auto source = open(MINIOS_LAB_FS_SECCOMP_ADDFD_PATH, O_RDONLY);
    if (source < 0) {
        return 6;
    }
    addfd = {};
    addfd.id = request.id + 1000;
    addfd.flags = 0;
    addfd.srcfd = static_cast<uint32_t>(source);
    errno = 0;
    if (!seccomp_addfd_errno_equal(syscall(SYS_ioctl, listener_fd, MINIOS_LAB_FS_SECCOMP_IOCTL_NOTIF_ADDFD,
                                           reinterpret_cast<unsigned long>(&addfd)),
                                   ENOENT)) {
        close(source);
        return 7;
    }
    addfd = {};
    addfd.id = request.id;
    addfd.flags = MINIOS_LAB_FS_SECCOMP_ADDFD_BAD_FLAG;
    addfd.srcfd = static_cast<uint32_t>(source);
    errno = 0;
    if (!seccomp_addfd_errno_equal(syscall(SYS_ioctl, listener_fd, MINIOS_LAB_FS_SECCOMP_IOCTL_NOTIF_ADDFD,
                                           reinterpret_cast<unsigned long>(&addfd)),
                                   EINVAL)) {
        close(source);
        return 8;
    }
    addfd = {};
    addfd.id = request.id;
    addfd.srcfd = static_cast<uint32_t>(source);
    addfd.newfd_flags = MINIOS_LAB_FS_SECCOMP_ADDFD_BAD_FD_FLAG;
    errno = 0;
    if (!seccomp_addfd_errno_equal(syscall(SYS_ioctl, listener_fd, MINIOS_LAB_FS_SECCOMP_IOCTL_NOTIF_ADDFD,
                                           reinterpret_cast<unsigned long>(&addfd)),
                                   EINVAL)) {
        close(source);
        return 9;
    }
    addfd = {};
    addfd.id = request.id;
    addfd.srcfd = static_cast<uint32_t>(source);
    addfd.newfd = 7;
    errno = 0;
    if (!seccomp_addfd_errno_equal(syscall(SYS_ioctl, listener_fd, MINIOS_LAB_FS_SECCOMP_IOCTL_NOTIF_ADDFD,
                                           reinterpret_cast<unsigned long>(&addfd)),
                                   EINVAL)) {
        close(source);
        return 10;
    }
    addfd = {};
    addfd.id = request.id;
    addfd.srcfd = 9000;
    errno = 0;
    if (!seccomp_addfd_errno_equal(syscall(SYS_ioctl, listener_fd, MINIOS_LAB_FS_SECCOMP_IOCTL_NOTIF_ADDFD,
                                           reinterpret_cast<unsigned long>(&addfd)),
                                   EBADF)) {
        close(source);
        return 11;
    }
    addfd = {};
    addfd.id = request.id;
    addfd.flags = MINIOS_LAB_FS_SECCOMP_ADDFD_FLAG_SETFD;
    addfd.srcfd = static_cast<uint32_t>(source);
    addfd.newfd = MINIOS_LAB_FS_SECCOMP_ADDFD_TOO_LARGE_FD;
    errno = 0;
    if (!seccomp_addfd_errno_equal(syscall(SYS_ioctl, listener_fd, MINIOS_LAB_FS_SECCOMP_IOCTL_NOTIF_ADDFD,
                                           reinterpret_cast<unsigned long>(&addfd)),
                                   EBADF)) {
        close(source);
        return 12;
    }
    addfd = {};
    addfd.id = request.id;
    addfd.srcfd = static_cast<uint32_t>(source);
    const auto first_added = syscall(SYS_ioctl, listener_fd, MINIOS_LAB_FS_SECCOMP_IOCTL_NOTIF_ADDFD,
                                     reinterpret_cast<unsigned long>(&addfd));
    if (first_added < 0) {
        close(source);
        return 13;
    }
    close(source);
    response = {};
    response.id = request.id;
    response.val = first_added;
    if (syscall(SYS_ioctl, listener_fd, MINIOS_LAB_FS_SECCOMP_IOCTL_NOTIF_SEND,
                reinterpret_cast<unsigned long>(&response)) != 0) {
        return 14;
    }
    if (!waited_child_ok(first_child)) {
        return 15;
    }

    // flags=SEND: atomically install at the lowest free target fd with O_CLOEXEC.
    const auto send_child = fork();
    if (send_child < 0) {
        return 16;
    }
    if (!send_child) {
        _exit(procinfo_seccomp_notify_addfd_target_child(listener_fd, -1, 1));
    }
    if (receive_seccomp_notification(listener_fd, request) != 0) {
        return 17;
    }
    const auto send_source = open(MINIOS_LAB_FS_SECCOMP_ADDFD_PATH, O_RDONLY);
    if (send_source < 0) {
        return 18;
    }
    addfd = {};
    addfd.id = request.id;
    addfd.flags = MINIOS_LAB_FS_SECCOMP_ADDFD_FLAG_SEND;
    addfd.srcfd = static_cast<uint32_t>(send_source);
    addfd.newfd_flags = MINIOS_LAB_FS_SECCOMP_ADDFD_O_CLOEXEC;
    const auto send_added = syscall(SYS_ioctl, listener_fd, MINIOS_LAB_FS_SECCOMP_IOCTL_NOTIF_ADDFD,
                                    reinterpret_cast<unsigned long>(&addfd));
    close(send_source);
    if (send_added < 0) {
        return 19;
    }
    if (!waited_child_ok(send_child)) {
        return 20;
    }
    // Already replied by ADDFD|SEND; a later ADDFD with the same id must fail.
    const auto after_source = open(MINIOS_LAB_FS_SECCOMP_ADDFD_PATH, O_RDONLY);
    if (after_source < 0) {
        return 21;
    }
    addfd = {};
    addfd.id = request.id;
    addfd.flags = 0;
    addfd.srcfd = static_cast<uint32_t>(after_source);
    errno = 0;
    const auto after_send = syscall(SYS_ioctl, listener_fd, MINIOS_LAB_FS_SECCOMP_IOCTL_NOTIF_ADDFD,
                                    reinterpret_cast<unsigned long>(&addfd));
    close(after_source);
    if (after_send != -1) {
        return 21;
    }
    if (errno != ENOENT && errno != EINPROGRESS) {
        return 22;
    }

    // SETFD|SEND: replace a pre-opened target descriptor with the supervisor's file.
    const auto fixed_child = fork();
    if (fixed_child < 0) {
        return 23;
    }
    if (!fixed_child) {
        _exit(procinfo_seccomp_notify_addfd_target_child(
            listener_fd, static_cast<int32_t>(MINIOS_LAB_FS_SECCOMP_ADDFD_FIXED_FD), 1));
    }
    if (receive_seccomp_notification(listener_fd, request) != 0) {
        return 24;
    }
    const auto fixed_source = open(MINIOS_LAB_FS_SECCOMP_ADDFD_PATH, O_RDONLY);
    if (fixed_source < 0) {
        return 25;
    }
    addfd = {};
    addfd.id = request.id;
    addfd.flags = MINIOS_LAB_FS_SECCOMP_ADDFD_FLAG_SETFD | MINIOS_LAB_FS_SECCOMP_ADDFD_FLAG_SEND;
    addfd.srcfd = static_cast<uint32_t>(fixed_source);
    addfd.newfd = MINIOS_LAB_FS_SECCOMP_ADDFD_FIXED_FD;
    addfd.newfd_flags = MINIOS_LAB_FS_SECCOMP_ADDFD_O_CLOEXEC;
    const auto fixed_added = syscall(SYS_ioctl, listener_fd, MINIOS_LAB_FS_SECCOMP_IOCTL_NOTIF_ADDFD,
                                     reinterpret_cast<unsigned long>(&addfd));
    close(fixed_source);
    if (fixed_added != static_cast<long>(MINIOS_LAB_FS_SECCOMP_ADDFD_FIXED_FD)) {
        return 26;
    }
    if (!waited_child_ok(fixed_child)) {
        return 27;
    }
    unlink(MINIOS_LAB_FS_SECCOMP_ADDFD_PATH);
    close(listener_fd);
    return 0;
}

int32_t procinfo_seccomp_notify_extended() {
    const struct {
        int32_t (*fn)();
        int32_t code;
    } scenarios[] = {{procinfo_seccomp_notify_basic_child, 1},
                     {procinfo_seccomp_notify_killable_child, 2},
                     {procinfo_seccomp_notify_addfd_scenario, 3},
                     {procinfo_seccomp_notify_restart_before_recv, 4}};
    for (const auto& scenario : scenarios) {
        const auto child = fork();
        if (child < 0) {
            return scenario.code;
        }
        if (!child) {
            _exit(scenario.fn());
        }
        if (!waited_child_ok(child)) {
            return scenario.code + 4;
        }
    }
    return 0;
}

int32_t procinfo_seccomp() {
    const auto filter_child = fork();
    if (filter_child < 0) {
        return 1;
    }
    if (!filter_child) {
        _exit(procinfo_seccomp_filter_child());
    }
    int32_t status = 0;
    if (waitpid(filter_child, &status, 0) != filter_child) {
        return 2;
    }
    if (!WIFEXITED(status) || WEXITSTATUS(status) != 0) {
        return 3;
    }
    const auto permission_child = fork();
    if (permission_child < 0) {
        return 4;
    }
    if (!permission_child) {
        _exit(procinfo_seccomp_permission_child());
    }
    int32_t permission_status = 0;
    if (waitpid(permission_child, &permission_status, 0) != permission_child) {
        return 5;
    }
    if (!WIFEXITED(permission_status) || WEXITSTATUS(permission_status) != 0) {
        return 6;
    }
    int pipe_fds[2]{};
    if (pipe(pipe_fds) != 0) {
        return 7;
    }
    const auto strict_ok = fork();
    if (strict_ok < 0) {
        close(pipe_fds[0]);
        close(pipe_fds[1]);
        return 8;
    }
    if (!strict_ok) {
        close(pipe_fds[0]);
        _exit(procinfo_seccomp_strict_allowed_child(pipe_fds[1]));
    }
    close(pipe_fds[1]);
    char byte = 0;
    const auto got = read(pipe_fds[0], &byte, 1);
    close(pipe_fds[0]);
    int32_t strict_status = 0;
    if (waitpid(strict_ok, &strict_status, 0) != strict_ok) {
        return 9;
    }
    if (got != 1 || byte != 's') {
        return 10;
    }
    if (!WIFEXITED(strict_status) || WEXITSTATUS(strict_status) != 0) {
        return 11;
    }
    const auto strict_kill = fork();
    if (strict_kill < 0) {
        return 12;
    }
    if (!strict_kill) {
        _exit(procinfo_seccomp_strict_kill_child());
    }
    int32_t kill_status = 0;
    if (waitpid(strict_kill, &kill_status, 0) != strict_kill) {
        return 13;
    }
    if (!WIFSIGNALED(kill_status) || WTERMSIG(kill_status) != SIGKILL) {
        return 14;
    }
    const auto filter_flags_child = fork();
    if (filter_flags_child < 0) {
        return 36;
    }
    if (!filter_flags_child) {
        _exit(procinfo_seccomp_flags_child());
    }
    int32_t filter_flags_status = 0;
    if (waitpid(filter_flags_child, &filter_flags_status, 0) != filter_flags_child) {
        return 37;
    }
    if (!WIFEXITED(filter_flags_status) || WEXITSTATUS(filter_flags_status) != 0) {
        return 38;
    }
    constexpr char MINIOS_LAB_FS_SECCOMP_KILL_CORE_PATH[] = "/tmp/abi/seccomp-kill-core";
    char original_core_pattern[256]{};
    size_t original_core_pattern_length = 0;
    if (!read_status_text("/proc/sys/kernel/core_pattern", original_core_pattern, sizeof(original_core_pattern),
                          original_core_pattern_length)) {
        return 39;
    }
    unlink(MINIOS_LAB_FS_SECCOMP_KILL_CORE_PATH);
    if (!write_text_to_path("/proc/sys/kernel/core_pattern", "/tmp/abi/seccomp-kill-core\n")) {
        return 40;
    }
    const auto filter_kill = fork();
    if (filter_kill < 0) {
        return 15;
    }
    if (!filter_kill) {
        _exit(procinfo_seccomp_action_filter_child(MINIOS_LAB_FS_SECCOMP_RET_KILL_PROCESS));
    }
    int32_t filter_kill_status = 0;
    if (waitpid(filter_kill, &filter_kill_status, 0) != filter_kill) {
        return 16;
    }
    int32_t core_result = 0;
    if (!WIFSIGNALED(filter_kill_status) || WTERMSIG(filter_kill_status) != SIGSYS) {
        core_result = 17;
    }
    const auto core_fd = open(MINIOS_LAB_FS_SECCOMP_KILL_CORE_PATH, O_RDONLY);
    if (core_result == 0 && core_fd < 0) {
        core_result = 41;
    }
    if (core_fd >= 0) {
        close(core_fd);
    }
    unlink(MINIOS_LAB_FS_SECCOMP_KILL_CORE_PATH);
    if (!write_text_to_path("/proc/sys/kernel/core_pattern", original_core_pattern)) {
        return 42;
    }
    if (core_result != 0) {
        return core_result;
    }
    const auto filter_trap = fork();
    if (filter_trap < 0) {
        return 18;
    }
    if (!filter_trap) {
        _exit(procinfo_seccomp_action_filter_child(MINIOS_LAB_FS_SECCOMP_RET_TRAP));
    }
    int32_t filter_trap_status = 0;
    if (waitpid(filter_trap, &filter_trap_status, 0) != filter_trap) {
        return 19;
    }
    if (!WIFSIGNALED(filter_trap_status) || WTERMSIG(filter_trap_status) != SIGSYS) {
        return 20;
    }
    const auto filter_trap_handler = fork();
    if (filter_trap_handler < 0) {
        return 33;
    }
    if (!filter_trap_handler) {
        _exit(procinfo_seccomp_trap_handler_child());
    }
    int32_t filter_trap_handler_status = 0;
    if (waitpid(filter_trap_handler, &filter_trap_handler_status, 0) != filter_trap_handler) {
        return 34;
    }
    if (!WIFEXITED(filter_trap_handler_status) || WEXITSTATUS(filter_trap_handler_status) != 0) {
        return 35;
    }
    const auto filter_trace = fork();
    if (filter_trace < 0) {
        return 21;
    }
    if (!filter_trace) {
        _exit(procinfo_seccomp_action_filter_child(MINIOS_LAB_FS_SECCOMP_RET_TRACE));
    }
    int32_t filter_trace_status = 0;
    if (waitpid(filter_trace, &filter_trace_status, 0) != filter_trace) {
        return 22;
    }
    if (!WIFEXITED(filter_trace_status) || WEXITSTATUS(filter_trace_status) != 0) {
        return 23;
    }
    const auto trace_tracer_status = procinfo_seccomp_trace_tracer_scenario();
    if (trace_tracer_status != 0) {
        return 50 + trace_tracer_status;
    }
    const auto ptrace_status = procinfo_ptrace_core();
    if (ptrace_status != 0) {
        return 70 + ptrace_status;
    }
    const auto filter_log = fork();
    if (filter_log < 0) {
        return 24;
    }
    if (!filter_log) {
        _exit(procinfo_seccomp_action_filter_child(MINIOS_LAB_FS_SECCOMP_RET_LOG));
    }
    int32_t filter_log_status = 0;
    if (waitpid(filter_log, &filter_log_status, 0) != filter_log) {
        return 25;
    }
    if (!WIFEXITED(filter_log_status) || WEXITSTATUS(filter_log_status) != 0) {
        return 26;
    }
    const auto filter_user_notif = fork();
    if (filter_user_notif < 0) {
        return 27;
    }
    if (!filter_user_notif) {
        _exit(procinfo_seccomp_action_filter_child(MINIOS_LAB_FS_SECCOMP_RET_USER_NOTIF));
    }
    int32_t filter_user_notif_status = 0;
    if (waitpid(filter_user_notif, &filter_user_notif_status, 0) != filter_user_notif) {
        return 28;
    }
    if (!WIFEXITED(filter_user_notif_status) || WEXITSTATUS(filter_user_notif_status) != 0) {
        return 29;
    }
    const auto filter_kill_thread = fork();
    if (filter_kill_thread < 0) {
        return 30;
    }
    if (!filter_kill_thread) {
        _exit(procinfo_seccomp_action_filter_child(MINIOS_LAB_FS_SECCOMP_RET_KILL_THREAD));
    }
    int32_t filter_kill_thread_status = 0;
    if (waitpid(filter_kill_thread, &filter_kill_thread_status, 0) != filter_kill_thread) {
        return 31;
    }
    if (!WIFSIGNALED(filter_kill_thread_status) || WTERMSIG(filter_kill_thread_status) != SIGSYS) {
        return 32;
    }
    const auto filter_kill_thread_multithread = fork();
    if (filter_kill_thread_multithread < 0) {
        return 43;
    }
    if (!filter_kill_thread_multithread) {
        _exit(procinfo_seccomp_kill_thread_multithread_child());
    }
    int32_t filter_kill_thread_multithread_status = 0;
    if (waitpid(filter_kill_thread_multithread, &filter_kill_thread_multithread_status, 0) !=
        filter_kill_thread_multithread) {
        return 44;
    }
    if (!WIFEXITED(filter_kill_thread_multithread_status) || WEXITSTATUS(filter_kill_thread_multithread_status) != 0) {
        return 45;
    }
    const auto extended = procinfo_seccomp_extended();
    if (extended != 0) {
        return 60 + extended;
    }
    return 0;
}

int32_t procinfo() {
    const auto saved_mask = umask(0022);
    char buffer[2048]{};
    size_t length = 0;
    if (!read_status_text("/proc/self/status", buffer, sizeof(buffer), length)) {
        umask(saved_mask);
        return 1;
    }
    char value[256]{};
    if (!status_line(buffer, "Name:", value, sizeof(value))) {
        umask(saved_mask);
        return 2;
    }
    if (!value[0]) {
        umask(saved_mask);
        return 2;
    }
    if (!status_line(buffer, "Umask:", value, sizeof(value)) || strcmp(value, "0022") != 0) {
        umask(saved_mask);
        return 3;
    }
    if (!status_line(buffer, "Uid:", value, sizeof(value))) {
        umask(saved_mask);
        return 4;
    }
    uint64_t numbers[4]{};
    if (!parse_status_numbers(value, numbers, 4)) {
        umask(saved_mask);
        return 5;
    }
    for (size_t i = 0; i < 4; ++i) {
        if (numbers[i] != 0) {
            umask(saved_mask);
            return 5;
        }
    }
    if (!status_line(buffer, "Tgid:", value, sizeof(value))) {
        umask(saved_mask);
        return 6;
    }
    uint64_t tgid = 0;
    if (!parse_status_numbers(value, &tgid, 1)) {
        umask(saved_mask);
        return 7;
    }
    if (!status_line(buffer, "Pid:", value, sizeof(value))) {
        umask(saved_mask);
        return 8;
    }
    uint64_t pid = 0;
    if (!parse_status_numbers(value, &pid, 1) || static_cast<int32_t>(pid) != getpid()) {
        umask(saved_mask);
        return 9;
    }
    LabCapData caps[2]{};
    if (!get_capabilities(caps)) {
        umask(saved_mask);
        return 10;
    }
    const auto expected_effective = (static_cast<uint64_t>(caps[1].effective) << 32) | caps[0].effective;
    if (!status_line(buffer, "CapEff:", value, sizeof(value))) {
        umask(saved_mask);
        return 11;
    }
    uint64_t effective = 0;
    if (!parse_status_hex(value, effective) || effective != expected_effective) {
        umask(saved_mask);
        return 12;
    }
    if (!status_line(buffer, "CapPrm:", value, sizeof(value))) {
        umask(saved_mask);
        return 13;
    }
    uint64_t permitted = 0;
    const auto expected_permitted = (static_cast<uint64_t>(caps[1].permitted) << 32) | caps[0].permitted;
    if (!parse_status_hex(value, permitted) || permitted != expected_permitted) {
        umask(saved_mask);
        return 14;
    }
    if (!status_line(buffer, "CapInh:", value, sizeof(value))) {
        umask(saved_mask);
        return 15;
    }
    uint64_t inheritable = 0;
    if (!parse_status_hex(value, inheritable) || inheritable != 0) {
        umask(saved_mask);
        return 16;
    }
    if (!status_line(buffer, "CapAmb:", value, sizeof(value))) {
        umask(saved_mask);
        return 17;
    }
    uint64_t ambient = 0;
    if (!parse_status_hex(value, ambient) || ambient != 0) {
        umask(saved_mask);
        return 18;
    }
    if (!status_line(buffer, "CapBnd:", value, sizeof(value))) {
        umask(saved_mask);
        return 19;
    }
    uint64_t bounding = 0;
    if (!parse_status_hex(value, bounding) || bounding == 0) {
        umask(saved_mask);
        return 20;
    }
    constexpr uint32_t MINIOS_LAB_FS_CAP_BOUND_INDEX = 10;
    if (prctl(PR_CAPBSET_READ, MINIOS_LAB_FS_CAP_BOUND_INDEX, 0, 0, 0) != 1) {
        umask(saved_mask);
        return 30;
    }
    if (prctl(PR_CAPBSET_DROP, MINIOS_LAB_FS_CAP_BOUND_INDEX, 0, 0, 0) != 0) {
        umask(saved_mask);
        return 31;
    }
    if (prctl(PR_CAPBSET_READ, MINIOS_LAB_FS_CAP_BOUND_INDEX, 0, 0, 0) != 0) {
        umask(saved_mask);
        return 32;
    }
    char path[64]{};
    if (!format_pid_status_path(path, sizeof(path), static_cast<uint32_t>(getpid()))) {
        umask(saved_mask);
        return 21;
    }
    char second[2048]{};
    size_t second_length = 0;
    if (!read_status_text(path, second, sizeof(second), second_length)) {
        umask(saved_mask);
        return 22;
    }
    if (!status_line(second, "CapEff:", value, sizeof(value))) {
        umask(saved_mask);
        return 23;
    }
    uint64_t second_effective = 0;
    if (!parse_status_hex(value, second_effective) || second_effective != effective) {
        umask(saved_mask);
        return 24;
    }
    if (tgid) {
        if (getpid() == static_cast<int32_t>(pid) && tgid != pid) {
            umask(saved_mask);
            return 25;
        }
    }
    if (!directory_has_entry("/proc", "self")) {
        umask(saved_mask);
        return 35;
    }
    char own_pid[32]{};
    auto own_pid_value = static_cast<uint32_t>(getpid());
    size_t own_pid_len = 0;
    char pid_digits[16]{};
    do {
        pid_digits[own_pid_len++] = static_cast<char>('0' + own_pid_value % 10);
        own_pid_value /= 10;
    } while (own_pid_value);
    for (size_t i = 0; i < own_pid_len; ++i) {
        own_pid[i] = pid_digits[own_pid_len - 1 - i];
    }
    own_pid[own_pid_len] = '\0';
    if (!directory_has_entry("/proc", own_pid)) {
        umask(saved_mask);
        return 36;
    }
    if (!directory_has_entry("/proc/self", "status")) {
        umask(saved_mask);
        return 37;
    }
    if (!directory_has_entry("/proc/self", "maps")) {
        umask(saved_mask);
        return 38;
    }
    if (!directory_has_entry("/proc/self", "limits")) {
        umask(saved_mask);
        return 39;
    }
    if (!directory_has_entry("/proc/self", "fd")) {
        umask(saved_mask);
        return 40;
    }
    if (!directory_has_entry("/proc/self", "fdinfo")) {
        umask(saved_mask);
        return 41;
    }
    if (!directory_has_entry("/proc/self", "cmdline")) {
        umask(saved_mask);
        return 42;
    }
    if (!directory_has_entry("/proc/self", "stat")) {
        umask(saved_mask);
        return 43;
    }
    if (!directory_has_entry("/proc/self", "environ")) {
        umask(saved_mask);
        return 44;
    }
    if (!directory_has_entry("/proc/self", "comm")) {
        umask(saved_mask);
        return 45;
    }
    if (!directory_has_entry("/proc/self/ns", "user")) {
        umask(saved_mask);
        return 46;
    }
    if (!directory_has_entry("/proc/self", "oom_score_adj")) {
        umask(saved_mask);
        return 47;
    }
    if (!directory_has_entry("/proc/self", "timerslack_ns")) {
        umask(saved_mask);
        return 120;
    }
    if (!directory_has_entry("/proc/self", "statm")) {
        umask(saved_mask);
        return 121;
    }
    if (!directory_has_entry("/proc/self", "oom_score")) {
        umask(saved_mask);
        return 122;
    }
    if (!directory_has_entry("/proc/self", "coredump_filter")) {
        umask(saved_mask);
        return 123;
    }
    if (!directory_has_entry("/proc/self", "wchan")) {
        umask(saved_mask);
        return 124;
    }
    const auto dynamic = procinfo_dynamic_files(static_cast<uint32_t>(pid));
    if (dynamic) {
        umask(saved_mask);
        return dynamic;
    }
    const auto marker = procinfo_exec_marker();
    if (marker) {
        umask(saved_mask);
        return marker;
    }
    const auto pdeath = procinfo_pdeathsig();
    if (pdeath) {
        umask(saved_mask);
        return 500 + pdeath;
    }
    const auto dumpable = procinfo_dumpable();
    if (dumpable) {
        umask(saved_mask);
        return 60 + dumpable;
    }
    const auto timer_controls = procinfo_timer_controls();
    if (timer_controls) {
        umask(saved_mask);
        return 180 + timer_controls;
    }
    const auto memory_views = procinfo_memory_views();
    if (memory_views) {
        umask(saved_mask);
        return 140 + memory_views;
    }
    const auto coredump_filter = procinfo_coredump_filter();
    if (coredump_filter) {
        umask(saved_mask);
        return 160 + coredump_filter;
    }
    const auto coredump = procinfo_coredump();
    if (coredump) {
        umask(saved_mask);
        return 190 + coredump;
    }
    const auto wchan = procinfo_wchan();
    if (wchan) {
        umask(saved_mask);
        return 260 + wchan;
    }
    const auto auxv = procinfo_auxv();
    if (auxv) {
        umask(saved_mask);
        return 200 + auxv;
    }
    const auto extra_views = procinfo_extra_views();
    if (extra_views) {
        umask(saved_mask);
        return 280 + extra_views;
    }
    const auto misc_prctls = procinfo_misc_prctls();
    if (misc_prctls) {
        umask(saved_mask);
        return 220 + misc_prctls;
    }
    const auto seccomp = procinfo_seccomp();
    if (seccomp) {
        umask(saved_mask);
        return 300 + seccomp;
    }
    if (open("/proc/4294967295/status", O_RDONLY) != -1) {
        umask(saved_mask);
        return 26;
    }
    if (!write_text_to_path("/proc/self/oom_score_adj", "-300\n")) {
        umask(saved_mask);
        return 48;
    }
    umask(saved_mask);
    const auto child = fork();
    if (child < 0) {
        return 27;
    }
    if (!child) {
        _exit(procinfo_child());
    }
    int32_t status = 0;
    if (waitpid(child, &status, 0) != child) {
        return 28;
    }
    if (!write_text_to_path("/proc/self/oom_score_adj", "0\n")) {
        return 49;
    }
    if (!WIFEXITED(status) || WEXITSTATUS(status) != 0) {
        return 29;
    }
    return report("procinfo-ok\n");
}

constexpr char MINIOS_LAB_FS_CRED_EXEC_PATH[] = "/tmp/abi/fs-setid-exec";
constexpr char MINIOS_LAB_FS_CRED_CAP_XATTR[] = "security.capability";
constexpr char MINIOS_LAB_FS_CRED_FSUID_PATH[] = "/tmp/abi/fs-fsuid-secret";
constexpr uint64_t MINIOS_LAB_FS_CRED_CAP_LOW_FULL = 0xFFFFFFFFULL;
constexpr uint64_t MINIOS_LAB_FS_CRED_CAP_HIGH_FULL = 0x1FFULL;
constexpr uint64_t MINIOS_LAB_FS_CRED_CAP_BIT10 = 1ULL << 10;
constexpr uint32_t MINIOS_LAB_FS_CRED_SECBIT_NOROOT = 1U << 0;
constexpr uint32_t MINIOS_LAB_FS_CRED_SECBIT_NOROOT_LOCKED = 1U << 1;
constexpr uint32_t MINIOS_LAB_FS_CRED_SECBIT_NO_SETUID_FIXUP = 1U << 2;
constexpr uint32_t MINIOS_LAB_FS_CRED_SECBIT_KEEP_CAPS = 1U << 4;
constexpr uint32_t MINIOS_LAB_FS_CRED_SECBIT_KEEP_CAPS_LOCKED = 1U << 5;
constexpr uint32_t MINIOS_LAB_FS_CRED_SECBIT_NO_CAP_AMBIENT_RAISE = 1U << 6;
constexpr uint32_t MINIOS_LAB_FS_CRED_SECBIT_NO_CAP_AMBIENT_RAISE_LOCKED = 1U << 7;

bool copy_file_with_mode(const char* source_path, const char* destination_path, mode_t mode) {
    const auto source = open(source_path, O_RDONLY);
    if (source < 0) {
        return false;
    }
    const auto destination = open(destination_path, O_CREAT | O_RDWR | O_TRUNC, mode);
    if (destination < 0) {
        close(source);
        return false;
    }
    char buffer[4096]{};
    bool ok = true;
    for (;;) {
        const auto count = read(source, buffer, sizeof(buffer));
        if (count < 0) {
            ok = false;
            break;
        }
        if (count == 0) {
            break;
        }
        if (write(destination, buffer, static_cast<size_t>(count)) != count) {
            ok = false;
            break;
        }
    }
    close(source);
    close(destination);
    if (!ok) {
        return false;
    }
    return chmod(destination_path, mode) == 0;
}

bool capability_sets_equal(const LabCapData data[2], uint64_t permitted, uint64_t effective, uint64_t inheritable) {
    const auto actual_permitted = (static_cast<uint64_t>(data[1].permitted) << 32) | data[0].permitted;
    const auto actual_effective = (static_cast<uint64_t>(data[1].effective) << 32) | data[0].effective;
    const auto actual_inheritable = (static_cast<uint64_t>(data[1].inheritable) << 32) | data[0].inheritable;
    return actual_permitted == permitted && actual_effective == effective && actual_inheritable == inheritable;
}

bool ambient_bit_is_set(uint32_t index) {
    return prctl(PR_CAP_AMBIENT, PR_CAP_AMBIENT_IS_SET, index, 0, 0) == 1;
}

bool credential_ids_match(uint32_t first, uint32_t second, uint32_t third, uint32_t expected_first,
                          uint32_t expected_second, uint32_t expected_third) {
    return first == expected_first && second == expected_second && third == expected_third;
}

bool status_projection_matches(const uint64_t* numbers, uint64_t expected_last) {
    for (size_t i = 0; i < 3; ++i) {
        if (numbers[i] != 0) {
            return false;
        }
    }
    return numbers[3] == expected_last;
}

bool exec_securebits_scenario(const char* scenario) {
    if (!strcmp(scenario, "noroot-exec")) {
        return true;
    }
    if (!strcmp(scenario, "keepcaps-exec")) {
        return true;
    }
    return !strcmp(scenario, "nofixup-exec");
}

int32_t credential_child(int32_t argc, char** argv) {
    if (argc != 3) {
        return 1;
    }
    const char* const mode = argv[2];
    uint32_t uid = 0;
    uint32_t euid = 0;
    uint32_t suid = 0;
    uint32_t gid = 0;
    uint32_t egid = 0;
    uint32_t sgid = 0;
    if (getresuid(&uid, &euid, &suid) != 0) {
        return 2;
    }
    if (getresgid(&gid, &egid, &sgid) != 0) {
        return 2;
    }
    LabCapData caps[2]{};
    if (!get_capabilities(caps)) {
        return 3;
    }
    if (!strcmp(mode, "setuid-root")) {
        if (!credential_ids_match(uid, euid, suid, 1000, 0, 0)) {
            return 4;
        }
        if (!credential_ids_match(gid, egid, sgid, 2000, 2000, 2000)) {
            return 5;
        }
        constexpr uint64_t MINIOS_LAB_FS_CRED_FULL =
            (MINIOS_LAB_FS_CRED_CAP_HIGH_FULL << 32) | MINIOS_LAB_FS_CRED_CAP_LOW_FULL;
        if (!capability_sets_equal(caps, MINIOS_LAB_FS_CRED_FULL, MINIOS_LAB_FS_CRED_FULL, 0)) {
            return 6;
        }
        if (ambient_bit_is_set(10)) {
            return 7;
        }
        return 0;
    }
    if (!strcmp(mode, "setgid")) {
        if (!credential_ids_match(uid, euid, suid, 1000, 1000, 1000)) {
            return 8;
        }
        if (!credential_ids_match(gid, egid, sgid, 2000, 5000, 5000)) {
            return 9;
        }
        return capability_sets_equal(caps, 0, 0, 0) ? 0 : 10;
    }
    if (!strcmp(mode, "setgid-noexec")) {
        if (!credential_ids_match(gid, egid, sgid, 2000, 2000, 2000)) {
            return 11;
        }
        return capability_sets_equal(caps, 0, 0, 0) ? 0 : 12;
    }
    if (!strcmp(mode, "setuid-nonroot")) {
        if (!credential_ids_match(uid, euid, suid, 1000, 1234, 1234)) {
            return 13;
        }
        if (!credential_ids_match(gid, egid, sgid, 2000, 2000, 2000)) {
            return 14;
        }
        return capability_sets_equal(caps, 0, 0, 0) ? 0 : 15;
    }
    if (!strcmp(mode, "root-setuid")) {
        if (!credential_ids_match(uid, euid, suid, 0, 1234, 1234)) {
            return 16;
        }
        if (!credential_ids_match(gid, egid, sgid, 0, 0, 0)) {
            return 17;
        }
        constexpr uint64_t MINIOS_LAB_FS_CRED_FULL =
            (MINIOS_LAB_FS_CRED_CAP_HIGH_FULL << 32) | MINIOS_LAB_FS_CRED_CAP_LOW_FULL;
        return capability_sets_equal(caps, MINIOS_LAB_FS_CRED_FULL, 0, 0) ? 0 : 18;
    }
    if (!strcmp(mode, "setuid-fcap")) {
        if (!credential_ids_match(uid, euid, suid, 1000, 0, 0)) {
            return 19;
        }
        if (!capability_sets_equal(caps, MINIOS_LAB_FS_CRED_CAP_BIT10, MINIOS_LAB_FS_CRED_CAP_BIT10, 0)) {
            return 20;
        }
        if (ambient_bit_is_set(10)) {
            return 21;
        }
        return 0;
    }
    if (!strcmp(mode, "no-new-privs-after") || !strcmp(mode, "no-new-privs-plain")) {
        if (!credential_ids_match(uid, euid, suid, 1000, 1000, 1000)) {
            return 40;
        }
        if (!credential_ids_match(gid, egid, sgid, 2000, 2000, 2000)) {
            return 41;
        }
        if (!capability_sets_equal(caps, 0, 0, 0)) {
            return 42;
        }
        if (prctl(PR_GET_NO_NEW_PRIVS, 0, 0, 0, 0) != 1) {
            return 43;
        }
        int32_t pdeath = 0;
        if (prctl(PR_GET_PDEATHSIG, &pdeath, 0, 0, 0) != 0) {
            return 44;
        }
        const auto expected_pdeath = !strcmp(mode, "no-new-privs-plain") ? SIGUSR2 : 0;
        if (pdeath != expected_pdeath) {
            return 45;
        }
        return 0;
    }
    if (!strcmp(mode, "noroot-after")) {
        if (!credential_ids_match(uid, euid, suid, 0, 0, 0)) {
            return 22;
        }
        if (!capability_sets_equal(caps, 0, 0, 0)) {
            return 23;
        }
        const auto bits = prctl(PR_GET_SECUREBITS, 0, 0, 0, 0);
        if (bits != static_cast<int32_t>(MINIOS_LAB_FS_CRED_SECBIT_NOROOT | MINIOS_LAB_FS_CRED_SECBIT_NOROOT_LOCKED)) {
            return 24;
        }
        return 0;
    }
    if (!strcmp(mode, "keepcaps-after")) {
        if (!credential_ids_match(uid, euid, suid, 1000, 1000, 1000)) {
            return 25;
        }
        constexpr uint64_t MINIOS_LAB_FS_CRED_FULL =
            (MINIOS_LAB_FS_CRED_CAP_HIGH_FULL << 32) | MINIOS_LAB_FS_CRED_CAP_LOW_FULL;
        if (!capability_sets_equal(caps, MINIOS_LAB_FS_CRED_FULL, 0, 0)) {
            return 26;
        }
        const auto bits = prctl(PR_GET_SECUREBITS, 0, 0, 0, 0);
        if ((bits & static_cast<int32_t>(MINIOS_LAB_FS_CRED_SECBIT_KEEP_CAPS)) == 0) {
            return 27;
        }
        if (prctl(PR_GET_KEEPCAPS, 0, 0, 0, 0) != 1) {
            return 28;
        }
        return 0;
    }
    if (!strcmp(mode, "keepcaps-exec-after")) {
        if (!credential_ids_match(uid, euid, suid, 0, 0, 0)) {
            return 29;
        }
        constexpr uint64_t MINIOS_LAB_FS_CRED_FULL =
            (MINIOS_LAB_FS_CRED_CAP_HIGH_FULL << 32) | MINIOS_LAB_FS_CRED_CAP_LOW_FULL;
        if (!capability_sets_equal(caps, MINIOS_LAB_FS_CRED_FULL, MINIOS_LAB_FS_CRED_FULL, 0)) {
            return 30;
        }
        if (prctl(PR_GET_KEEPCAPS, 0, 0, 0, 0) != 0) {
            return 31;
        }
        const auto bits = prctl(PR_GET_SECUREBITS, 0, 0, 0, 0);
        if ((bits & static_cast<int32_t>(MINIOS_LAB_FS_CRED_SECBIT_KEEP_CAPS)) != 0) {
            return 32;
        }
        return 0;
    }
    if (!strcmp(mode, "nofixup-after")) {
        if (!credential_ids_match(uid, euid, suid, 1000, 1000, 1000)) {
            return 33;
        }
        constexpr uint64_t MINIOS_LAB_FS_CRED_FULL =
            (MINIOS_LAB_FS_CRED_CAP_HIGH_FULL << 32) | MINIOS_LAB_FS_CRED_CAP_LOW_FULL;
        if (!capability_sets_equal(caps, MINIOS_LAB_FS_CRED_FULL, MINIOS_LAB_FS_CRED_FULL, 0)) {
            return 34;
        }
        const auto bits = prctl(PR_GET_SECUREBITS, 0, 0, 0, 0);
        if ((bits & static_cast<int32_t>(MINIOS_LAB_FS_CRED_SECBIT_NO_SETUID_FIXUP)) == 0) {
            return 35;
        }
        return 0;
    }
    if (!strcmp(mode, "nofixup-exec-after")) {
        if (!credential_ids_match(uid, euid, suid, 0, 0, 0)) {
            return 36;
        }
        constexpr uint64_t MINIOS_LAB_FS_CRED_FULL =
            (MINIOS_LAB_FS_CRED_CAP_HIGH_FULL << 32) | MINIOS_LAB_FS_CRED_CAP_LOW_FULL;
        if (!capability_sets_equal(caps, MINIOS_LAB_FS_CRED_FULL, MINIOS_LAB_FS_CRED_FULL, 0)) {
            return 37;
        }
        const auto bits = prctl(PR_GET_SECUREBITS, 0, 0, 0, 0);
        if (bits != static_cast<int32_t>(MINIOS_LAB_FS_CRED_SECBIT_NO_SETUID_FIXUP)) {
            return 38;
        }
        return 0;
    }
    return 39;
}

int32_t run_exec_child(uint32_t uid, uint32_t gid, bool drop_ids, const char* mode) {
    const auto child = fork();
    if (child < 0) {
        return -1;
    }
    if (!child) {
        if (drop_ids) {
            if (setgroups(0, nullptr) != 0) {
                _exit(110);
            }
            if (setresgid(gid, gid, gid) != 0) {
                _exit(111);
            }
            if (setresuid(uid, uid, uid) != 0) {
                _exit(112);
            }
        }
        const char* const args[] = {MINIOS_LAB_FS_CRED_EXEC_PATH, "credchild", mode, nullptr};
        const char* const env[] = {nullptr};
        execve(MINIOS_LAB_FS_CRED_EXEC_PATH, const_cast<char* const*>(args), const_cast<char* const*>(env));
        _exit(113);
    }
    int32_t status = 0;
    if (waitpid(child, &status, 0) != child) {
        return -1;
    }
    if (!WIFEXITED(status)) {
        return -2;
    }
    return WEXITSTATUS(status);
}

int32_t run_no_new_privs_exec(const char* path, const char* mode) {
    const auto child = fork();
    if (child < 0) {
        return -1;
    }
    if (!child) {
        if (setgroups(0, nullptr) != 0) {
            _exit(18);
        }
        if (setresgid(2000, 2000, 2000) != 0) {
            _exit(19);
        }
        if (setresuid(1000, 1000, 1000) != 0) {
            _exit(20);
        }
        if (prctl(PR_SET_PDEATHSIG, SIGUSR2, 0, 0, 0) != 0) {
            _exit(21);
        }
        const char* const args[] = {path, "credchild", mode, nullptr};
        const char* const env[] = {nullptr};
        execve(path, const_cast<char* const*>(args), const_cast<char* const*>(env));
        _exit(22);
    }
    int32_t status = 0;
    if (waitpid(child, &status, 0) != child) {
        return -1;
    }
    if (!WIFEXITED(status)) {
        return -2;
    }
    return WEXITSTATUS(status);
}

int32_t run_no_new_privs_worker() {
    const auto child = fork();
    if (child < 0) {
        return -1;
    }
    if (!child) {
        if (prctl(PR_GET_NO_NEW_PRIVS, 0, 0, 0, 0) != 0) {
            _exit(1);
        }
        if (prctl(PR_SET_NO_NEW_PRIVS, 0, 0, 0, 0) != -1 || errno != EINVAL) {
            _exit(2);
        }
        if (prctl(PR_SET_NO_NEW_PRIVS, 2, 0, 0, 0) != -1 || errno != EINVAL) {
            _exit(3);
        }
        if (prctl(PR_SET_NO_NEW_PRIVS, 1, 1, 0, 0) != -1 || errno != EINVAL) {
            _exit(4);
        }
        if (prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0) {
            _exit(5);
        }
        if (prctl(PR_GET_NO_NEW_PRIVS, 0, 0, 0, 0) != 1) {
            _exit(6);
        }
        if (prctl(PR_SET_NO_NEW_PRIVS, 0, 0, 0, 0) != -1 || errno != EINVAL) {
            _exit(7);
        }
        if (prctl(PR_GET_NO_NEW_PRIVS, 0, 0, 0, 0) != 1) {
            _exit(8);
        }
        const auto inherited = fork();
        if (inherited < 0) {
            _exit(9);
        }
        if (!inherited) {
            _exit(prctl(PR_GET_NO_NEW_PRIVS, 0, 0, 0, 0) == 1 ? 0 : 10);
        }
        int32_t status = 0;
        if (waitpid(inherited, &status, 0) != inherited) {
            _exit(11);
        }
        if (!WIFEXITED(status) || WEXITSTATUS(status) != 0) {
            _exit(12);
        }
        if (run_no_new_privs_exec(MINIOS_LAB_FS_CRED_EXEC_PATH, "no-new-privs-after") != 0) {
            _exit(17);
        }
        if (run_no_new_privs_exec("/musl", "no-new-privs-plain") != 0) {
            _exit(23);
        }
        _exit(0);
    }
    int32_t status = 0;
    if (waitpid(child, &status, 0) != child) {
        return -1;
    }
    if (!WIFEXITED(status)) {
        return -2;
    }
    return WEXITSTATUS(status);
}

int32_t securebits_worker(const char* scenario) {
    if (!strcmp(scenario, "locks")) {
        if (prctl(PR_GET_SECUREBITS, 0, 0, 0, 0) != 0) {
            return 1;
        }
        if (prctl(PR_SET_SECUREBITS, 0x100, 0, 0, 0) != -1 || errno != EPERM) {
            return 2;
        }
        if (prctl(PR_SET_SECUREBITS, MINIOS_LAB_FS_CRED_SECBIT_NOROOT, 0, 0, 0) != 0) {
            return 3;
        }
        if (prctl(PR_GET_SECUREBITS, 0, 0, 0, 0) != static_cast<int32_t>(MINIOS_LAB_FS_CRED_SECBIT_NOROOT)) {
            return 4;
        }
        const auto noroot_locked = MINIOS_LAB_FS_CRED_SECBIT_NOROOT | MINIOS_LAB_FS_CRED_SECBIT_NOROOT_LOCKED;
        if (prctl(PR_SET_SECUREBITS, noroot_locked, 0, 0, 0) != 0) {
            return 5;
        }
        if (prctl(PR_SET_SECUREBITS, MINIOS_LAB_FS_CRED_SECBIT_NOROOT, 0, 0, 0) != -1 || errno != EPERM) {
            return 6;
        }
        if (prctl(PR_SET_SECUREBITS, 0, 0, 0, 0) != -1 || errno != EPERM) {
            return 7;
        }
        if (prctl(PR_GET_SECUREBITS, 0, 0, 0, 0) != static_cast<int32_t>(noroot_locked)) {
            return 8;
        }
        const auto with_nofixup = noroot_locked | MINIOS_LAB_FS_CRED_SECBIT_NO_SETUID_FIXUP;
        if (prctl(PR_SET_SECUREBITS, with_nofixup, 0, 0, 0) != 0) {
            return 9;
        }
        if (prctl(PR_GET_SECUREBITS, 0, 0, 0, 0) != static_cast<int32_t>(with_nofixup)) {
            return 10;
        }
        if (prctl(PR_SET_SECUREBITS, noroot_locked, 0, 0, 0) != 0) {
            return 11;
        }
        if (prctl(PR_SET_SECUREBITS, noroot_locked | MINIOS_LAB_FS_CRED_SECBIT_KEEP_CAPS_LOCKED, 0, 0, 0) != 0) {
            return 12;
        }
        if (prctl(PR_SET_KEEPCAPS, 2, 0, 0, 0) != -1 || errno != EINVAL) {
            return 13;
        }
        return 0;
    }
    if (!strcmp(scenario, "keepcaps-prctl")) {
        if (prctl(PR_GET_KEEPCAPS, 0, 0, 0, 0) != 0) {
            return 20;
        }
        if (prctl(PR_SET_KEEPCAPS, 1, 0, 0, 0) != 0 || prctl(PR_GET_KEEPCAPS, 0, 0, 0, 0) != 1) {
            return 21;
        }
        const auto keep_locked = MINIOS_LAB_FS_CRED_SECBIT_KEEP_CAPS | MINIOS_LAB_FS_CRED_SECBIT_KEEP_CAPS_LOCKED;
        if (prctl(PR_SET_SECUREBITS, keep_locked, 0, 0, 0) != 0) {
            return 22;
        }
        if (prctl(PR_SET_KEEPCAPS, 0, 0, 0, 0) != -1 || errno != EPERM) {
            return 23;
        }
        if (prctl(PR_GET_KEEPCAPS, 0, 0, 0, 0) != 1) {
            return 24;
        }
        return 0;
    }
    if (!strcmp(scenario, "ambient")) {
        if (!set_low_capability_sets(0xFFFFFFFFU, 0xFFFFFFFFU, MINIOS_LAB_FS_CRED_CAP_BIT10)) {
            return 30;
        }
        if (prctl(PR_SET_SECUREBITS, MINIOS_LAB_FS_CRED_SECBIT_NO_CAP_AMBIENT_RAISE, 0, 0, 0) != 0) {
            return 31;
        }
        if (prctl(PR_CAP_AMBIENT, PR_CAP_AMBIENT_RAISE, 10, 0, 0) != -1 || errno != EPERM) {
            return 32;
        }
        if (prctl(PR_SET_SECUREBITS, 0, 0, 0, 0) != 0) {
            return 33;
        }
        if (prctl(PR_CAP_AMBIENT, PR_CAP_AMBIENT_RAISE, 10, 0, 0) != 0) {
            return 34;
        }
        if (!ambient_bit_is_set(10)) {
            return 35;
        }
        const auto locked_ambient =
            MINIOS_LAB_FS_CRED_SECBIT_NO_CAP_AMBIENT_RAISE | MINIOS_LAB_FS_CRED_SECBIT_NO_CAP_AMBIENT_RAISE_LOCKED;
        if (prctl(PR_SET_SECUREBITS, locked_ambient, 0, 0, 0) != 0) {
            return 36;
        }
        if (prctl(PR_SET_SECUREBITS, 0, 0, 0, 0) != -1 || errno != EPERM) {
            return 37;
        }
        return 0;
    }
    if (!strcmp(scenario, "nonroot-denied")) {
        if (setgroups(0, nullptr) != 0) {
            return 40;
        }
        if (setresgid(2000, 2000, 2000) != 0) {
            return 41;
        }
        if (setresuid(1000, 1000, 1000) != 0) {
            return 42;
        }
        if (prctl(PR_SET_SECUREBITS, MINIOS_LAB_FS_CRED_SECBIT_NOROOT, 0, 0, 0) != -1 || errno != EPERM) {
            return 43;
        }
        if (prctl(PR_GET_SECUREBITS, 0, 0, 0, 0) != 0) {
            return 44;
        }
        return 0;
    }
    if (!strcmp(scenario, "fsuid")) {
        if (prctl(PR_SET_DUMPABLE, 1, 0, 0, 0) != 0) {
            return 89;
        }
        if (syscall(SYS_setfsgid, 5000) != 0) {
            return 70;
        }
        if (prctl(PR_GET_DUMPABLE, 0, 0, 0, 0) != 0) {
            return 90;
        }
        if (prctl(PR_SET_DUMPABLE, 1, 0, 0, 0) != 0) {
            return 91;
        }
        if (syscall(SYS_setfsuid, 1000) != 0) {
            return 71;
        }
        if (prctl(PR_GET_DUMPABLE, 0, 0, 0, 0) != 0) {
            return 92;
        }
        const auto group_read = open(MINIOS_LAB_FS_CRED_FSUID_PATH, O_RDONLY);
        if (group_read < 0) {
            return 72;
        }
        close(group_read);
        char status_text[2048]{};
        size_t status_len = 0;
        if (!read_status_text("/proc/self/status", status_text, sizeof(status_text), status_len)) {
            return 73;
        }
        char value[256]{};
        if (!status_line(status_text, "Uid:", value, sizeof(value))) {
            return 74;
        }
        uint64_t numbers[4]{};
        if (!parse_status_numbers(value, numbers, 4)) {
            return 75;
        }
        if (!status_projection_matches(numbers, 1000)) {
            return 76;
        }
        if (!status_line(status_text, "Gid:", value, sizeof(value))) {
            return 77;
        }
        if (!parse_status_numbers(value, numbers, 4)) {
            return 78;
        }
        if (!status_projection_matches(numbers, 5000)) {
            return 79;
        }
        if (syscall(SYS_setfsgid, 2000) != 5000) {
            return 80;
        }
        const auto denied_group = open(MINIOS_LAB_FS_CRED_FSUID_PATH, O_RDONLY);
        if (denied_group >= 0) {
            close(denied_group);
            return 81;
        }
        if (errno != EACCES) {
            return 82;
        }
        if (!set_low_capability_sets(0, 0xFFFFFFFFU, 0)) {
            return 83;
        }
        if (syscall(SYS_setfsgid, 5000) != 2000) {
            return 84;
        }
        if (syscall(SYS_setfsuid, 5000) != 1000) {
            return 85;
        }
        if (syscall(SYS_setfsgid, 0) != 2000) {
            return 86;
        }
        if (syscall(SYS_setfsuid, 0) != 1000) {
            return 87;
        }
        const auto restored = open(MINIOS_LAB_FS_CRED_FSUID_PATH, O_RDONLY);
        if (restored < 0) {
            return 88;
        }
        close(restored);
        return 0;
    }
    if (!strcmp(scenario, "fork-inherit")) {
        const auto bits = MINIOS_LAB_FS_CRED_SECBIT_NOROOT | MINIOS_LAB_FS_CRED_SECBIT_NOROOT_LOCKED;
        if (prctl(PR_SET_SECUREBITS, bits, 0, 0, 0) != 0) {
            return 50;
        }
        const auto child = fork();
        if (child < 0) {
            return 51;
        }
        if (!child) {
            const auto seen = prctl(PR_GET_SECUREBITS, 0, 0, 0, 0);
            _exit(seen == static_cast<int32_t>(bits) ? 0 : 52);
        }
        int32_t status = 0;
        if (waitpid(child, &status, 0) != child) {
            return 53;
        }
        if (!WIFEXITED(status)) {
            return 53;
        }
        if (WEXITSTATUS(status) != 0) {
            return 53;
        }
        return 0;
    }
    if (exec_securebits_scenario(scenario)) {
        uint32_t bits = MINIOS_LAB_FS_CRED_SECBIT_NOROOT | MINIOS_LAB_FS_CRED_SECBIT_NOROOT_LOCKED;
        const char* child_mode = "noroot-after";
        if (!strcmp(scenario, "keepcaps-exec")) {
            bits = MINIOS_LAB_FS_CRED_SECBIT_KEEP_CAPS;
            child_mode = "keepcaps-exec-after";
        } else if (!strcmp(scenario, "nofixup-exec")) {
            bits = MINIOS_LAB_FS_CRED_SECBIT_NO_SETUID_FIXUP;
            child_mode = "nofixup-exec-after";
        }
        if (prctl(PR_SET_SECUREBITS, bits, 0, 0, 0) != 0) {
            return 60;
        }
        const char* const args[] = {MINIOS_LAB_FS_CRED_EXEC_PATH, "credchild", child_mode, nullptr};
        const char* const env[] = {nullptr};
        execve(MINIOS_LAB_FS_CRED_EXEC_PATH, const_cast<char* const*>(args), const_cast<char* const*>(env));
        return 61;
    }
    return 99;
}

int32_t run_securebits_worker(const char* scenario) {
    const auto child = fork();
    if (child < 0) {
        return -1;
    }
    if (!child) {
        _exit(securebits_worker(scenario));
    }
    int32_t status = 0;
    if (waitpid(child, &status, 0) != child) {
        return -1;
    }
    if (!WIFEXITED(status)) {
        return -2;
    }
    return WEXITSTATUS(status);
}

int32_t securebits() {
    unlink(MINIOS_LAB_FS_CRED_EXEC_PATH);
    unlink(MINIOS_LAB_FS_CRED_FSUID_PATH);
    if (!copy_file_with_mode("/musl", MINIOS_LAB_FS_CRED_EXEC_PATH, 0755)) {
        return 1;
    }
    const auto secret_fd = open(MINIOS_LAB_FS_CRED_FSUID_PATH, O_CREAT | O_RDWR | O_TRUNC, 0640);
    if (secret_fd < 0) {
        return 1;
    }
    close(secret_fd);
    if (chown(MINIOS_LAB_FS_CRED_FSUID_PATH, 0, 5000) != 0) {
        return 1;
    }
    if (chmod(MINIOS_LAB_FS_CRED_FSUID_PATH, 0040) != 0) {
        return 1;
    }
    struct stat info{};
    if (chmod(MINIOS_LAB_FS_CRED_EXEC_PATH, 04755) != 0) {
        return 2;
    }
    if (stat(MINIOS_LAB_FS_CRED_EXEC_PATH, &info) != 0) {
        return 3;
    }
    if ((info.st_mode & 07777) != 04755) {
        return 4;
    }
    if (chmod(MINIOS_LAB_FS_CRED_EXEC_PATH, 0755) != 0) {
        return 5;
    }
    if (chown(MINIOS_LAB_FS_CRED_EXEC_PATH, 0, 0) != 0) {
        return 6;
    }
    if (chmod(MINIOS_LAB_FS_CRED_EXEC_PATH, 04755) != 0) {
        return 7;
    }
    if (run_exec_child(1000, 2000, true, "setuid-root") != 0) {
        return 10;
    }
    if (chown(MINIOS_LAB_FS_CRED_EXEC_PATH, 0, 5000) != 0) {
        return 11;
    }
    if (chmod(MINIOS_LAB_FS_CRED_EXEC_PATH, 02755) != 0) {
        return 12;
    }
    if (run_exec_child(1000, 2000, true, "setgid") != 0) {
        return 13;
    }
    if (chmod(MINIOS_LAB_FS_CRED_EXEC_PATH, 02745) != 0) {
        return 14;
    }
    if (run_exec_child(1000, 2000, true, "setgid-noexec") != 0) {
        return 15;
    }
    if (chown(MINIOS_LAB_FS_CRED_EXEC_PATH, 1234, 1234) != 0) {
        return 16;
    }
    if (chmod(MINIOS_LAB_FS_CRED_EXEC_PATH, 04755) != 0) {
        return 17;
    }
    if (run_exec_child(1000, 2000, true, "setuid-nonroot") != 0) {
        return 18;
    }
    if (run_exec_child(0, 0, false, "root-setuid") != 0) {
        return 19;
    }
    if (chown(MINIOS_LAB_FS_CRED_EXEC_PATH, 0, 0) != 0) {
        return 20;
    }
    if (chmod(MINIOS_LAB_FS_CRED_EXEC_PATH, 04755) != 0) {
        return 21;
    }
    const auto fcap = make_file_cap(MINIOS_LAB_FS_CAP_EFFECTIVE_MAGIC, 1U << 10, 0);
    if (setxattr(MINIOS_LAB_FS_CRED_EXEC_PATH, MINIOS_LAB_FS_CRED_CAP_XATTR, &fcap, sizeof(fcap), 0) != 0) {
        return 22;
    }
    if (run_exec_child(1000, 2000, true, "setuid-fcap") != 0) {
        return 23;
    }
    const auto no_new_privs_result = run_no_new_privs_worker();
    if (no_new_privs_result != 0) {
        return 100 + no_new_privs_result;
    }
    if (chmod(MINIOS_LAB_FS_CRED_EXEC_PATH, 04755) != 0) {
        return 24;
    }
    if (chown(MINIOS_LAB_FS_CRED_EXEC_PATH, 0, 5000) != 0) {
        return 25;
    }
    if (stat(MINIOS_LAB_FS_CRED_EXEC_PATH, &info) != 0) {
        return 66;
    }
    if ((info.st_mode & 04000U) != 0) {
        return 67;
    }
    if (getxattr(MINIOS_LAB_FS_CRED_EXEC_PATH, MINIOS_LAB_FS_CRED_CAP_XATTR, nullptr, 0) != -1 || errno != ENODATA) {
        return 68;
    }
    if (chown(MINIOS_LAB_FS_CRED_EXEC_PATH, 0, 0) != 0) {
        return 24;
    }
    if (chmod(MINIOS_LAB_FS_CRED_EXEC_PATH, 0755) != 0) {
        return 25;
    }
    const char* const worker_scenarios[] = {"locks",          "keepcaps-prctl", "ambient",
                                            "nonroot-denied", "fsuid",          "fork-inherit"};
    for (const auto* const scenario : worker_scenarios) {
        const auto result = run_securebits_worker(scenario);
        if (result != 0) {
            return 30 + result;
        }
    }
    const char* const exec_scenarios[] = {"noroot-exec", "keepcaps-exec", "nofixup-exec"};
    for (const auto* const scenario : exec_scenarios) {
        const auto result = run_securebits_worker(scenario);
        if (result != 0) {
            return 60 + result;
        }
    }
    unlink(MINIOS_LAB_FS_CRED_EXEC_PATH);
    unlink(MINIOS_LAB_FS_CRED_FSUID_PATH);
    return report("securebits-ok\n");
}

constexpr char MINIOS_LAB_FS_USERNS_OWNED_PATH[] = "/tmp/abi/userns-owned";
constexpr char MINIOS_LAB_FS_USERNS_OTHER_PATH[] = "/tmp/abi/userns-other";
constexpr char MINIOS_LAB_FS_USERNS_UNMAPPED_PATH[] = "/tmp/abi/userns-unmapped";
constexpr char MINIOS_LAB_FS_USERNS_CREATED_PATH[] = "/tmp/abi/userns-created";
constexpr char MINIOS_LAB_FS_USERNS_CLONED_PATH[] = "/tmp/abi/userns-cloned";
constexpr char MINIOS_LAB_FS_USERNS_SETNS_PATH[] = "/tmp/abi/userns-setns-created";
constexpr char MINIOS_LAB_FS_USERNS_COMBINED_MOUNT_DIR[] = "/tmp/abi/userns-combined-mount";
constexpr char MINIOS_LAB_FS_USERNS_COMBINED_MOUNT_FILE[] = "/tmp/abi/userns-combined-mount/probe";
constexpr char MINIOS_LAB_FS_USERNS_COMBINED_TEXT[] = "combined-ns";
constexpr char MINIOS_LAB_FS_USERNS_COMBINED_HOSTNAME[] = "combined-host";
constexpr char MINIOS_LAB_FS_USERNS_ROOT_USER_LINK[] = "user:[4026531837]";
constexpr char MINIOS_LAB_FS_USERNS_ROOT_MNT_LINK[] = "mnt:[4026531841]";
constexpr char MINIOS_LAB_FS_USERNS_ROOT_UTS_LINK[] = "uts:[4026531838]";
constexpr char MINIOS_LAB_FS_USERNS_ROOT_IPC_LINK[] = "ipc:[4026531839]";
constexpr char MINIOS_LAB_FS_USERNS_ROOT_NET_LINK[] = "net:[4026531840]";
constexpr char MINIOS_LAB_FS_USERNS_ROOT_PID_LINK[] = "pid:[4026531836]";
constexpr char MINIOS_LAB_FS_USERNS_ROOT_TIME_LINK[] = "time:[4026531834]";
constexpr char MINIOS_LAB_FS_USERNS_ROOT_CGROUP_LINK[] = "cgroup:[4026531835]";
constexpr unsigned long MINIOS_LAB_FS_USERNS_NEWNS_FLAG = 0x00020000UL;
constexpr unsigned long MINIOS_LAB_FS_USERNS_NEWUTS_FLAG = 0x04000000UL;
constexpr unsigned long MINIOS_LAB_FS_USERNS_NEWIPC_FLAG = 0x08000000UL;
constexpr unsigned long MINIOS_LAB_FS_USERNS_NEWNET_FLAG = 0x40000000UL;
constexpr unsigned long MINIOS_LAB_FS_USERNS_NEWUSER_FLAG = 0x10000000UL;
constexpr unsigned long MINIOS_LAB_FS_USERNS_NEWPID_FLAG = 0x20000000UL;
constexpr unsigned long MINIOS_LAB_FS_USERNS_NEWTIME_FLAG = 0x00000080UL;
constexpr unsigned long MINIOS_LAB_FS_USERNS_NEWCGROUP_FLAG = 0x02000000UL;
constexpr int64_t MINIOS_LAB_FS_TIME_NS_PER_SECOND = 1000000000LL;
constexpr int64_t MINIOS_LAB_FS_TIMER_SHORT_NS = 25'000'000LL;
constexpr int64_t MINIOS_LAB_FS_TIMER_PERIOD_NS = 20'000'000LL;
constexpr int64_t MINIOS_LAB_FS_TIMER_WAIT_NS = 75'000'000LL;
constexpr int64_t MINIOS_LAB_FS_TIMER_MIN_ELAPSED_NS = 10'000'000LL;
constexpr int64_t MINIOS_LAB_FS_TIMER_MAX_ELAPSED_NS = 3'000'000'000LL;
constexpr int64_t MINIOS_LAB_FS_TIMER_CPU_ADVANCE_NS = 50'000'000LL;
constexpr int64_t MINIOS_LAB_FS_TIMER_CPU_ARM_NS = 30'000'000LL;
constexpr int64_t MINIOS_LAB_FS_TIMER_CPU_THREAD_MIN_NS = 25'000'000LL;
constexpr int64_t MINIOS_LAB_FS_TIMER_CPU_WALL_TIMEOUT_NS = 2'000'000'000LL;
constexpr int64_t MINIOS_LAB_FS_TIMER_WORKER_DELAY_NS = 5'000'000L;
constexpr int64_t MINIOS_LAB_FS_TIMER_REALTIME_JUMP_SECONDS = 60;
constexpr int64_t MINIOS_LAB_FS_TIMER_REALTIME_DEADLINE_SECONDS = 3600;
constexpr int64_t MINIOS_LAB_FS_TIMER_REALTIME_TOLERANCE_SECONDS = 600;
constexpr int32_t MINIOS_LAB_FS_TIMER_SIGNAL_VALUE = 0x1234;
constexpr int32_t MINIOS_LAB_FS_TIMER_SI_TIMER = -2;
constexpr clockid_t MINIOS_LAB_FS_TIMER_BAD_CLOCK = static_cast<clockid_t>(12345);
constexpr int64_t MINIOS_LAB_FS_TIME_MONO_OFFSET_SECONDS = 1000000;
constexpr int64_t MINIOS_LAB_FS_TIME_MONO_OFFSET_NANOSECONDS = 500000000;
constexpr int64_t MINIOS_LAB_FS_TIME_BOOT_OFFSET_SECONDS = 2000000;
constexpr int64_t MINIOS_LAB_FS_TIME_TEST_TOLERANCE_NS = 60000000000LL;
constexpr unsigned long MINIOS_LAB_FS_USERNS_SIGCHLD_FLAG = 17UL;
constexpr uint64_t MINIOS_LAB_FS_USERNS_CLONE3_BAD_SIZE = 63;
constexpr uint64_t MINIOS_LAB_FS_USERNS_CLONE3_BAD_SIGNAL = 65;
constexpr int32_t MINIOS_LAB_FS_USERNS_CLONE3_FORK_CODE = 42;
constexpr char MINIOS_LAB_FS_USERNS_CLONE3_HOSTNAME[] = "clone3-time";
constexpr unsigned long MINIOS_LAB_FS_USERNS_CLONE3_CLONE_VM = 0x00000100UL;
constexpr unsigned long MINIOS_LAB_FS_USERNS_CLONE3_CLONE_FS = 0x00000200UL;
constexpr unsigned long MINIOS_LAB_FS_USERNS_CLONE3_CLONE_FILES = 0x00000400UL;
constexpr unsigned long MINIOS_LAB_FS_USERNS_CLONE3_CLONE_SIGHAND = 0x00000800UL;
constexpr uint64_t MINIOS_LAB_FS_USERNS_CLONE3_CLONE_CLEAR_SIGHAND = 1ULL << 32;
constexpr unsigned long MINIOS_LAB_FS_USERNS_CLONE_IO = 0x80000000UL;
constexpr unsigned long MINIOS_LAB_FS_USERNS_CLONE3_CLONE_THREAD = 0x00010000UL;
constexpr unsigned long MINIOS_LAB_FS_USERNS_CLONE3_CLONE_SYSVSEM = 0x00040000UL;
constexpr unsigned long MINIOS_LAB_FS_USERNS_CLONE3_CLONE_SETTLS = 0x00080000UL;
constexpr unsigned long MINIOS_LAB_FS_USERNS_CLONE3_CLONE_PARENT_SETTID = 0x00100000UL;
constexpr unsigned long MINIOS_LAB_FS_USERNS_CLONE3_CLONE_CHILD_CLEARTID = 0x00200000UL;
constexpr unsigned long MINIOS_LAB_FS_USERNS_CLONE3_CLONE_CHILD_SETTID = 0x01000000UL;
constexpr unsigned long MINIOS_LAB_FS_USERNS_CLONE3_CLONE_PIDFD = 0x00001000UL;
constexpr unsigned long MINIOS_LAB_FS_USERNS_CLONE3_CLONE_INTO_CGROUP = 1ULL << 33;
constexpr int32_t MINIOS_LAB_FS_USERNS_PIDFD_CHILD_CODE = 43;
constexpr uint32_t MINIOS_LAB_FS_USERNS_SET_TID_VALUE = 5000;
constexpr uint32_t MINIOS_LAB_FS_USERNS_SET_TID_NEW_ROOT_VALUE = 6000;
constexpr uint32_t MINIOS_LAB_FS_USERNS_SET_TID_NESTED_MID_VALUE = 77;
constexpr uint32_t MINIOS_LAB_FS_USERNS_SET_TID_NESTED_ROOT_VALUE = 6001;
constexpr char MINIOS_LAB_FS_PIDFD_GETFD_PATH[] = "/tmp/abi/pidfd-getfd";
constexpr char MINIOS_LAB_FS_PIDFD_GETFD_TEXT[] = "pidfd-getfd-data";
constexpr int32_t MINIOS_LAB_FS_PIDFD_GETFD_OFFSET = 6;
constexpr int32_t MINIOS_LAB_FS_PIDFD_GETFD_INVALID_FD = 9999;
constexpr int32_t MINIOS_LAB_FS_PIDFD_NONBLOCK_FLAG = 0x800;
constexpr int32_t MINIOS_LAB_FS_PIDFD_THREAD_FLAG = 0x80;
constexpr uint64_t MINIOS_LAB_FS_PIDFD_SIGNAL_THREAD_FLAG = 1ULL;
constexpr uint64_t MINIOS_LAB_FS_PIDFD_SIGNAL_THREAD_GROUP_FLAG = 2ULL;
constexpr uint64_t MINIOS_LAB_FS_PIDFD_SIGNAL_PROCESS_GROUP_FLAG = 4ULL;
constexpr uint64_t MINIOS_LAB_FS_PIDFD_SIGNAL_TWO_FLAGS = 3ULL;
constexpr uint64_t MINIOS_LAB_FS_PIDFD_SIGNAL_BAD_FLAG = 8ULL;
constexpr uint64_t MINIOS_LAB_FS_PIDFD_OPEN_BAD_FLAG = 0x1000ULL;
constexpr int32_t MINIOS_LAB_FS_PIDFD_SI_USER = 0;
constexpr int32_t MINIOS_LAB_FS_PIDFD_SI_QUEUE = -1;
constexpr int32_t MINIOS_LAB_FS_PIDFD_SI_TKILL = -6;
constexpr int32_t MINIOS_LAB_FS_PIDFD_CUSTOM_ERRNO = 7;
constexpr int32_t MINIOS_LAB_FS_PIDFD_CUSTOM_PID = 123;
constexpr int32_t MINIOS_LAB_FS_PIDFD_CUSTOM_UID = 456;
constexpr uint64_t MINIOS_LAB_FS_PIDFD_CUSTOM_VALUE = 0x1234ULL;
constexpr int32_t MINIOS_LAB_FS_PIDFD_BAD_SIGNAL = 65;
constexpr int32_t MINIOS_LAB_FS_PIDFD_EPOLL_TIMEOUT_MS = 0;
constexpr uint32_t MINIOS_LAB_FS_PIDFD_THREAD_WAIT_LIMIT = 1000000U;
constexpr uint32_t MINIOS_LAB_FS_PIDFD_POLL_RETRY_LIMIT = 1000000U;
constexpr unsigned long MINIOS_LAB_FS_PIDFD_IOCTL_CGROUP_NS = 0xFF01UL;
constexpr unsigned long MINIOS_LAB_FS_PIDFD_IOCTL_IPC_NS = 0xFF02UL;
constexpr unsigned long MINIOS_LAB_FS_PIDFD_IOCTL_MNT_NS = 0xFF03UL;
constexpr unsigned long MINIOS_LAB_FS_PIDFD_IOCTL_NET_NS = 0xFF04UL;
constexpr unsigned long MINIOS_LAB_FS_PIDFD_IOCTL_PID_NS = 0xFF05UL;
constexpr unsigned long MINIOS_LAB_FS_PIDFD_IOCTL_PID_FOR_CHILDREN_NS = 0xFF06UL;
constexpr unsigned long MINIOS_LAB_FS_PIDFD_IOCTL_TIME_NS = 0xFF07UL;
constexpr unsigned long MINIOS_LAB_FS_PIDFD_IOCTL_TIME_FOR_CHILDREN_NS = 0xFF08UL;
constexpr unsigned long MINIOS_LAB_FS_PIDFD_IOCTL_USER_NS = 0xFF09UL;
constexpr unsigned long MINIOS_LAB_FS_PIDFD_IOCTL_UTS_NS = 0xFF0AUL;
constexpr unsigned long MINIOS_LAB_FS_PIDFD_IOCTL_BAD = 0xFF7FUL;
constexpr char MINIOS_LAB_FS_PIDFD_UTS_CHILD_HOSTNAME[] = "pidfd-uts";
constexpr uint64_t MINIOS_LAB_FS_USERNS_CLONE3_TLS_VALUE = 0x123456789ABCDEF0ULL;
constexpr size_t MINIOS_LAB_FS_USERNS_CLONE3_STACK_BYTES = 65536;
constexpr int32_t MINIOS_LAB_FS_USERNS_CLONE3_WAIT_ITERATIONS = 1000000;
constexpr char MINIOS_LAB_FS_CGROUP_MOUNT[] = "/tmp/abi/cgroup-mount";
constexpr char MINIOS_LAB_FS_CGROUP_NS_MOUNT[] = "/tmp/abi/cgroup-ns-mount";
constexpr char MINIOS_LAB_FS_CGROUP_ROOT_PROCS[] = "/tmp/abi/cgroup-mount/cgroup.procs";
constexpr char MINIOS_LAB_FS_CGROUP_ROOT_CONTROLLERS[] = "/tmp/abi/cgroup-mount/cgroup.controllers";
constexpr char MINIOS_LAB_FS_CGROUP_ROOT_SUBTREE_CONTROL[] = "/tmp/abi/cgroup-mount/cgroup.subtree_control";
constexpr char MINIOS_LAB_FS_CGROUP_ROOT_PIDS_MAX[] = "/tmp/abi/cgroup-mount/pids.max";
constexpr char MINIOS_LAB_FS_CGROUP_ROOT_FREEZE[] = "/tmp/abi/cgroup-mount/cgroup.freeze";
constexpr char MINIOS_LAB_FS_CGROUP_ROOT_KILL[] = "/tmp/abi/cgroup-mount/cgroup.kill";
constexpr char MINIOS_LAB_FS_CGROUP_FREEZE_DIR[] = "/tmp/abi/cgroup-mount/freezer";
constexpr char MINIOS_LAB_FS_CGROUP_FREEZE_SUB[] = "/tmp/abi/cgroup-mount/freezer/sub";
constexpr char MINIOS_LAB_FS_CGROUP_FREEZE_PROCS[] = "/tmp/abi/cgroup-mount/freezer/cgroup.procs";
constexpr char MINIOS_LAB_FS_CGROUP_FREEZE_FILE[] = "/tmp/abi/cgroup-mount/freezer/cgroup.freeze";
constexpr char MINIOS_LAB_FS_CGROUP_FREEZE_EVENTS[] = "/tmp/abi/cgroup-mount/freezer/cgroup.events";
constexpr char MINIOS_LAB_FS_CGROUP_FREEZE_SUB_FILE[] = "/tmp/abi/cgroup-mount/freezer/sub/cgroup.freeze";
constexpr char MINIOS_LAB_FS_CGROUP_FREEZE_SUB_EVENTS[] = "/tmp/abi/cgroup-mount/freezer/sub/cgroup.events";
constexpr char MINIOS_LAB_FS_CGROUP_KILL_DIR[] = "/tmp/abi/cgroup-mount/killer";
constexpr char MINIOS_LAB_FS_CGROUP_KILL_INNER[] = "/tmp/abi/cgroup-mount/killer/inner";
constexpr char MINIOS_LAB_FS_CGROUP_KILL_FILE[] = "/tmp/abi/cgroup-mount/killer/cgroup.kill";
constexpr char MINIOS_LAB_FS_CGROUP_KILL_INNER_PROCS[] = "/tmp/abi/cgroup-mount/killer/inner/cgroup.procs";
constexpr size_t MINIOS_LAB_FS_CGROUP_FREEZE_DELAY_NS = 5000000L;
constexpr int MINIOS_LAB_FS_CGROUP_FREEZE_WAIT_ATTEMPTS = 200;
constexpr char MINIOS_LAB_FS_CGROUP_PARENT_ROOT_CONTROLLERS[] = "/tmp/abi/cgroup-mount/parent/cgroup.controllers";
constexpr char MINIOS_LAB_FS_CGROUP_PARENT_ROOT_SUBTREE_CONTROL[] =
    "/tmp/abi/cgroup-mount/parent/cgroup.subtree_control";
constexpr char MINIOS_LAB_FS_CGROUP_CHILD_CONTROLLERS[] = "/tmp/abi/cgroup-mount/parent/child/cgroup.controllers";
constexpr char MINIOS_LAB_FS_CGROUP_CHILD_MEMORY_MAX[] = "/tmp/abi/cgroup-mount/parent/child/memory.max";
constexpr char MINIOS_LAB_FS_CGROUP_CHILD_MEMORY_EVENTS[] = "/tmp/abi/cgroup-mount/parent/child/memory.events";
constexpr char MINIOS_LAB_FS_CGROUP_CHILD_MEMORY_PEAK[] = "/tmp/abi/cgroup-mount/parent/child/memory.peak";
constexpr char MINIOS_LAB_FS_CGROUP_CHILD_MEMORY_CURRENT[] = "/tmp/abi/cgroup-mount/parent/child/memory.current";
constexpr char MINIOS_LAB_FS_CGROUP_CHILD_CPU_MAX[] = "/tmp/abi/cgroup-mount/parent/child/cpu.max";
constexpr char MINIOS_LAB_FS_CGROUP_CHILD_CPU_STAT[] = "/tmp/abi/cgroup-mount/parent/child/cpu.stat";
constexpr char MINIOS_LAB_FS_CGROUP_CHILD_CPU_STAT_LOCAL[] = "/tmp/abi/cgroup-mount/parent/child/cpu.stat.local";
constexpr char MINIOS_LAB_FS_CGROUP_ROOT_CPU_STAT_LOCAL[] = "/tmp/abi/cgroup-mount/cpu.stat.local";
constexpr char MINIOS_LAB_FS_CGROUP_CHILD_MEMORY_STAT[] = "/tmp/abi/cgroup-mount/parent/child/memory.stat";
constexpr char MINIOS_LAB_FS_CGROUP_CHILD_MEMORY_SWAP_CURRENT[] =
    "/tmp/abi/cgroup-mount/parent/child/memory.swap.current";
constexpr char MINIOS_LAB_FS_CGROUP_CHILD_MEMORY_SWAP_MAX[] = "/tmp/abi/cgroup-mount/parent/child/memory.swap.max";
constexpr char MINIOS_LAB_FS_CGROUP_CHILD_MEMORY_SWAP_EVENTS[] =
    "/tmp/abi/cgroup-mount/parent/child/memory.swap.events";
constexpr char MINIOS_LAB_FS_CGROUP_CHILD_MEMORY_SWAP_HIGH[] = "/tmp/abi/cgroup-mount/parent/child/memory.swap.high";
constexpr char MINIOS_LAB_FS_CGROUP_CHILD_MEMORY_SWAP_PEAK[] = "/tmp/abi/cgroup-mount/parent/child/memory.swap.peak";
constexpr size_t MINIOS_LAB_FS_CGROUP_PEAK_PAGE_BYTES = 4096;
constexpr size_t MINIOS_LAB_FS_CGROUP_PEAK_MAP_BYTES = 2 * 1024 * 1024;
constexpr size_t MINIOS_LAB_FS_CGROUP_PEAK_KEEP_BYTES = 512 * 1024;
constexpr size_t MINIOS_LAB_FS_CGROUP_PEAK_GROW_BYTES = 512 * 1024;
constexpr size_t MINIOS_LAB_FS_CGROUP_PEAK_MIN_DROP_BYTES = 512 * 1024;
constexpr char MINIOS_LAB_FS_CGROUP_PEAK_READY = 'R';
constexpr char MINIOS_LAB_FS_CGROUP_PEAK_CMD_FREE = 'F';
constexpr char MINIOS_LAB_FS_CGROUP_PEAK_CMD_GROW = 'G';
constexpr char MINIOS_LAB_FS_CGROUP_PEAK_CMD_SHRINK = 'S';
constexpr char MINIOS_LAB_FS_CGROUP_PEAK_CMD_EXIT = 'X';
constexpr char MINIOS_LAB_FS_CGROUP_ROOT_STAT[] = "/tmp/abi/cgroup-mount/cgroup.stat";
constexpr char MINIOS_LAB_FS_CGROUP_STAT_GROUP[] = "/tmp/abi/cgroup-mount/statgroup";
constexpr char MINIOS_LAB_FS_CGROUP_STAT_A[] = "/tmp/abi/cgroup-mount/statgroup/a";
constexpr char MINIOS_LAB_FS_CGROUP_STAT_B[] = "/tmp/abi/cgroup-mount/statgroup/a/b";
constexpr char MINIOS_LAB_FS_CGROUP_STAT_FILE[] = "/tmp/abi/cgroup-mount/statgroup/cgroup.stat";
constexpr char MINIOS_LAB_FS_CGROUP_CHILD_PIDS_CONTROLLERS[] = "/tmp/abi/cgroup-mount/parent/child/cgroup.controllers";
constexpr char MINIOS_LAB_FS_CGROUP_PIDS_GROUP[] = "/tmp/abi/cgroup-mount/parent/pidsgroup";
constexpr char MINIOS_LAB_FS_CGROUP_PIDS_GROUP_PROCS[] = "/tmp/abi/cgroup-mount/parent/pidsgroup/cgroup.procs";
constexpr char MINIOS_LAB_FS_CGROUP_PIDS_GROUP_MAX[] = "/tmp/abi/cgroup-mount/parent/pidsgroup/pids.max";
constexpr char MINIOS_LAB_FS_CGROUP_PIDS_GROUP_CURRENT[] = "/tmp/abi/cgroup-mount/parent/pidsgroup/pids.current";
constexpr char MINIOS_LAB_FS_CGROUP_PIDS_GROUP_PEAK[] = "/tmp/abi/cgroup-mount/parent/pidsgroup/pids.peak";
constexpr char MINIOS_LAB_FS_CGROUP_PIDS_GROUP_EVENTS[] = "/tmp/abi/cgroup-mount/parent/pidsgroup/pids.events";
constexpr char MINIOS_LAB_FS_CGROUP_PIDS_GROUP_EVENTS_LOCAL[] =
    "/tmp/abi/cgroup-mount/parent/pidsgroup/pids.events.local";
constexpr char MINIOS_LAB_FS_CGROUP_PARENT_PIDS_CURRENT[] = "/tmp/abi/cgroup-mount/parent/pids.current";
constexpr char MINIOS_LAB_FS_CGROUP_PARENT_PIDS_PEAK[] = "/tmp/abi/cgroup-mount/parent/pids.peak";
constexpr char MINIOS_LAB_FS_CGROUP_PARENT_PIDS_EVENTS[] = "/tmp/abi/cgroup-mount/parent/pids.events";
constexpr char MINIOS_LAB_FS_CGROUP_PARENT_PIDS_EVENTS_LOCAL[] = "/tmp/abi/cgroup-mount/parent/pids.events.local";
constexpr char MINIOS_LAB_FS_CGROUP_BUSY[] = "/tmp/abi/cgroup-mount/busy";
constexpr char MINIOS_LAB_FS_CGROUP_BUSY_PROCS[] = "/tmp/abi/cgroup-mount/busy/cgroup.procs";
constexpr char MINIOS_LAB_FS_CGROUP_BUSY_SUBTREE_CONTROL[] = "/tmp/abi/cgroup-mount/busy/cgroup.subtree_control";
constexpr char MINIOS_LAB_FS_CGROUP_OUTSIDE_PROCS[] = "/tmp/abi/cgroup-mount/outside/cgroup.procs";
constexpr char MINIOS_LAB_FS_CGROUP_OUTSIDE_SUBTREE_CONTROL[] = "/tmp/abi/cgroup-mount/outside/cgroup.subtree_control";
constexpr char MINIOS_LAB_FS_CGROUP_PARENT[] = "/tmp/abi/cgroup-mount/parent";
constexpr char MINIOS_LAB_FS_CGROUP_PARENT_PROCS[] = "/tmp/abi/cgroup-mount/parent/cgroup.procs";
constexpr char MINIOS_LAB_FS_CGROUP_CHILD[] = "/tmp/abi/cgroup-mount/parent/child";
constexpr char MINIOS_LAB_FS_CGROUP_CHILD_PROCS[] = "/tmp/abi/cgroup-mount/parent/child/cgroup.procs";
constexpr char MINIOS_LAB_FS_CGROUP_OUTSIDE[] = "/tmp/abi/cgroup-mount/outside";
constexpr char MINIOS_LAB_FS_CGROUP_GROUP_A[] = "/tmp/abi/cgroup-mount/groupA";
constexpr char MINIOS_LAB_FS_CGROUP_GROUP_A_PROCS[] = "/tmp/abi/cgroup-mount/groupA/cgroup.procs";
constexpr char MINIOS_LAB_FS_CGROUP_GROUP_A_INNER[] = "/tmp/abi/cgroup-mount/groupA/inner";
constexpr char MINIOS_LAB_FS_CGROUP_GROUP_A_INNER_PROCS[] = "/tmp/abi/cgroup-mount/groupA/inner/cgroup.procs";
constexpr char MINIOS_LAB_FS_CGROUP_NS_ROOT_PROCS[] = "/tmp/abi/cgroup-ns-mount/cgroup.procs";
constexpr char MINIOS_LAB_FS_CGROUP_NS_ROOT_MEMORY_MAX[] = "/tmp/abi/cgroup-ns-mount/memory.max";
constexpr char MINIOS_LAB_FS_CGROUP_NS_INNER[] = "/tmp/abi/cgroup-ns-mount/inner";
constexpr char MINIOS_LAB_FS_CGROUP_NS_INNER_PROCS[] = "/tmp/abi/cgroup-ns-mount/inner/cgroup.procs";
constexpr char MINIOS_LAB_FS_CGROUP_NS_OUTSIDE[] = "/tmp/abi/cgroup-ns-mount/outside";
constexpr char MINIOS_LAB_FS_CGROUP_NS_GROUP_A[] = "/tmp/abi/cgroup-ns-mount/groupA";
constexpr char MINIOS_LAB_FS_CGROUP_NS_MIGRATE_A[] = "/tmp/abi/cgroup-mount/ns-migrate-a";
constexpr char MINIOS_LAB_FS_CGROUP_NS_MIGRATE_A_PROCS[] = "/tmp/abi/cgroup-mount/ns-migrate-a/cgroup.procs";
constexpr char MINIOS_LAB_FS_CGROUP_NS_MIGRATE_B[] = "/tmp/abi/cgroup-mount/ns-migrate-b";
constexpr char MINIOS_LAB_FS_CGROUP_NS_MIGRATE_B_PROCS[] = "/tmp/abi/cgroup-mount/ns-migrate-b/cgroup.procs";
constexpr char MINIOS_LAB_FS_CGROUP_NS_MIGRATE_C[] = "/tmp/abi/cgroup-mount/ns-migrate-c";
constexpr char MINIOS_LAB_FS_CGROUP_NS_MIGRATE_C_PROCS[] = "/tmp/abi/cgroup-mount/ns-migrate-c/cgroup.procs";
constexpr char MINIOS_LAB_FS_CGROUP_THREAD_ROOT[] = "/tmp/abi/cgroup-mount/thread-root";
constexpr char MINIOS_LAB_FS_CGROUP_THREAD_ROOT_TYPE[] = "/tmp/abi/cgroup-mount/thread-root/cgroup.type";
constexpr char MINIOS_LAB_FS_CGROUP_THREAD_ROOT_PROCS[] = "/tmp/abi/cgroup-mount/thread-root/cgroup.procs";
constexpr char MINIOS_LAB_FS_CGROUP_THREAD_ROOT_THREADS[] = "/tmp/abi/cgroup-mount/thread-root/cgroup.threads";
constexpr char MINIOS_LAB_FS_CGROUP_THREAD_ROOT_SUBTREE_CONTROL[] =
    "/tmp/abi/cgroup-mount/thread-root/cgroup.subtree_control";
constexpr char MINIOS_LAB_FS_CGROUP_THREAD_CHILD[] = "/tmp/abi/cgroup-mount/thread-root/threaded";
constexpr char MINIOS_LAB_FS_CGROUP_THREAD_CHILD_TYPE[] = "/tmp/abi/cgroup-mount/thread-root/threaded/cgroup.type";
constexpr char MINIOS_LAB_FS_CGROUP_THREAD_CHILD_PROCS[] = "/tmp/abi/cgroup-mount/thread-root/threaded/cgroup.procs";
constexpr char MINIOS_LAB_FS_CGROUP_THREAD_CHILD_THREADS[] =
    "/tmp/abi/cgroup-mount/thread-root/threaded/cgroup.threads";
constexpr char MINIOS_LAB_FS_CGROUP_THREAD_CHILD_CONTROLLERS[] =
    "/tmp/abi/cgroup-mount/thread-root/threaded/cgroup.controllers";
constexpr char MINIOS_LAB_FS_CGROUP_THREAD_CHILD_SUBTREE_CONTROL[] =
    "/tmp/abi/cgroup-mount/thread-root/threaded/cgroup.subtree_control";
constexpr char MINIOS_LAB_FS_CGROUP_THREAD_CHILD_KILL[] = "/tmp/abi/cgroup-mount/thread-root/threaded/cgroup.kill";
constexpr char MINIOS_LAB_FS_CGROUP_THREAD_CHILD_MEMORY_MAX[] = "/tmp/abi/cgroup-mount/thread-root/threaded/memory.max";
constexpr char MINIOS_LAB_FS_CGROUP_THREAD_GRAND[] = "/tmp/abi/cgroup-mount/thread-root/threaded/grand";
constexpr char MINIOS_LAB_FS_CGROUP_THREAD_GRAND_TYPE[] =
    "/tmp/abi/cgroup-mount/thread-root/threaded/grand/cgroup.type";
constexpr char MINIOS_LAB_FS_CGROUP_THREAD_GRAND_THREADS[] =
    "/tmp/abi/cgroup-mount/thread-root/threaded/grand/cgroup.threads";
constexpr char MINIOS_LAB_FS_CGROUP_THREAD_INVALID[] = "/tmp/abi/cgroup-mount/thread-root/invalid-domain";
constexpr char MINIOS_LAB_FS_CGROUP_THREAD_INVALID_TYPE[] =
    "/tmp/abi/cgroup-mount/thread-root/invalid-domain/cgroup.type";
constexpr char MINIOS_LAB_FS_CGROUP_THREAD_INVALID_SUBTREE_CONTROL[] =
    "/tmp/abi/cgroup-mount/thread-root/invalid-domain/cgroup.subtree_control";
constexpr char MINIOS_LAB_FS_CGROUP_THREAD_INVALID_PROCS[] =
    "/tmp/abi/cgroup-mount/thread-root/invalid-domain/cgroup.procs";
constexpr char MINIOS_LAB_FS_CGROUP_THREAD_OTHER[] = "/tmp/abi/cgroup-mount/other-domain";
constexpr char MINIOS_LAB_FS_CGROUP_THREAD_OTHER_TYPE[] = "/tmp/abi/cgroup-mount/other-domain/cgroup.type";
constexpr char MINIOS_LAB_FS_CGROUP_THREAD_OTHER_PROCS[] = "/tmp/abi/cgroup-mount/other-domain/cgroup.procs";
constexpr char MINIOS_LAB_FS_CGROUP_THREAD_OTHER_THREADS[] = "/tmp/abi/cgroup-mount/other-domain/cgroup.threads";
constexpr char MINIOS_LAB_FS_CGROUP_ROOT_TYPE[] = "/tmp/abi/cgroup-mount/cgroup.type";
constexpr uint32_t MINIOS_LAB_FS_CGROUP_THREAD_START_ATTEMPTS = 1000000U;
constexpr char MINIOS_LAB_FS_CGROUP_TYPE_DOMAIN[] = "domain\n";
constexpr char MINIOS_LAB_FS_CGROUP_TYPE_DOMAIN_THREADED[] = "domain threaded\n";
constexpr char MINIOS_LAB_FS_CGROUP_TYPE_DOMAIN_INVALID[] = "domain invalid\n";
constexpr char MINIOS_LAB_FS_CGROUP_TYPE_THREADED[] = "threaded\n";
constexpr uint64_t MINIOS_LAB_FS_USERNS_CAP_FULL =
    (static_cast<uint64_t>(MINIOS_LAB_FS_CRED_CAP_HIGH_FULL) << 32) | MINIOS_LAB_FS_CRED_CAP_LOW_FULL;
constexpr uint32_t MINIOS_LAB_FS_USERNS_OVERFLOW_ID = 65534;
constexpr size_t MINIOS_LAB_FS_UTS_FIELD_BYTES = 65;
constexpr char MINIOS_LAB_FS_UTS_HOSTNAME[] = "minios-uts";
constexpr char MINIOS_LAB_FS_UTS_DOMAINNAME[] = "minios.domain";
constexpr char MINIOS_LAB_FS_UTS_HOSTNAME_LINE[] = "minios-uts\n";
constexpr char MINIOS_LAB_FS_UTS_DOMAINNAME_LINE[] = "minios.domain\n";
constexpr char MINIOS_LAB_FS_UTS_PROC_HOSTNAME[] = "proc-host";
constexpr char MINIOS_LAB_FS_UTS_PROC_DOMAINNAME[] = "proc.domain";
constexpr char MINIOS_LAB_FS_UTS_PROC_HOSTNAME_LINE[] = "proc-host\n";
constexpr char MINIOS_LAB_FS_UTS_PROC_DOMAINNAME_LINE[] = "proc.domain\n";
constexpr char MINIOS_LAB_FS_MOUNT_POINT[] = "/tmp/abi/fs-mount-point";
constexpr char MINIOS_LAB_FS_MOUNT_SYMLINK[] = "/tmp/abi/fs-mount-link";
constexpr char MINIOS_LAB_FS_MOUNT_FILE[] = "/tmp/abi/fs-mount-point/mounted";
constexpr char MINIOS_LAB_FS_MOUNT_LINK[] = "/tmp/abi/fs-mount-point/link";
constexpr char MINIOS_LAB_FS_MOUNT_NOEXEC[] = "/tmp/abi/fs-mount-point/noexec";
constexpr char MINIOS_LAB_FS_MOUNT_NEW_FILE[] = "/tmp/abi/fs-mount-point/new-file";
constexpr char MINIOS_LAB_FS_MOUNT_NEW_DIR[] = "/tmp/abi/fs-mount-point/new-dir";
constexpr char MINIOS_LAB_FS_MOUNT_TEXT[] = "mounted-tmpfs";
constexpr char MINIOS_LAB_FS_MOUNT_DETACH_TEXT[] = "detached-open";
constexpr char MINIOS_LAB_FS_MOUNT_DETACH_CHANGED[] = "changed";
constexpr char MINIOS_LAB_FS_STACK_POINT[] = "/tmp/abi/fs-stack-point";
constexpr char MINIOS_LAB_FS_STACK_FILE[] = "/tmp/abi/fs-stack-point/tag";
constexpr char MINIOS_LAB_FS_STACK_SOURCE[] = "/tmp/abi/fs-stack-source";
constexpr char MINIOS_LAB_FS_STACK_SOURCE_FILE[] = "/tmp/abi/fs-stack-source/tag";
constexpr char MINIOS_LAB_FS_STACK_PEER[] = "/tmp/abi/fs-stack-peer";
constexpr char MINIOS_LAB_FS_STACK_PEER_FILE[] = "/tmp/abi/fs-stack-peer/tag";
constexpr char MINIOS_LAB_FS_STACK_LAYER1[] = "stack-layer1";
constexpr char MINIOS_LAB_FS_STACK_LAYER2[] = "stack-layer2";
constexpr char MINIOS_LAB_FS_STACK_LAYER3[] = "stack-layer3";
constexpr uint32_t MINIOS_LAB_FS_STACK_RETURN_BASE = 240;
constexpr uint32_t MINIOS_LAB_FS_FSTYPE_RETURN_BASE = 280;
constexpr char MINIOS_LAB_FS_RAMFS_POINT[] = "/tmp/abi/fs-ramfs";
constexpr char MINIOS_LAB_FS_RAMFS_FILE[] = "/tmp/abi/fs-ramfs/file";
constexpr char MINIOS_LAB_FS_RAMFS_TEXT[] = "ramfs-data";
constexpr char MINIOS_LAB_FS_OPTIONS_POINT[] = "/tmp/abi/fs-options";
constexpr char MINIOS_LAB_FS_OPTIONS_FILE[] = "/tmp/abi/fs-options/file";
constexpr char MINIOS_LAB_FS_INODES_POINT[] = "/tmp/abi/fs-inodes";
constexpr char MINIOS_LAB_FS_INODES_FILE_A[] = "/tmp/abi/fs-inodes/a";
constexpr char MINIOS_LAB_FS_INODES_FILE_B[] = "/tmp/abi/fs-inodes/b";
constexpr char MINIOS_LAB_FS_INODES_DIR[] = "/tmp/abi/fs-inodes/dir";
constexpr char MINIOS_LAB_FS_INODES_LINK[] = "/tmp/abi/fs-inodes/link";
constexpr char MINIOS_LAB_FS_SIZE_POINT[] = "/tmp/abi/fs-size";
constexpr char MINIOS_LAB_FS_SIZE_FILE_A[] = "/tmp/abi/fs-size/a";
constexpr char MINIOS_LAB_FS_SIZE_FILE_B[] = "/tmp/abi/fs-size/b";
constexpr size_t MINIOS_LAB_FS_SIZE_PAGE_BYTES = 4096;
constexpr size_t MINIOS_LAB_FS_SIZE_PAYLOAD_BYTES = 5000;
constexpr ssize_t MINIOS_LAB_FS_SIZE_INITIAL_BYTES = 3;
constexpr ssize_t MINIOS_LAB_FS_SIZE_PARTIAL_BYTES = 4093;
constexpr uint32_t MINIOS_LAB_FS_OPTIONS_MODE = 0700;
constexpr uint32_t MINIOS_LAB_FS_OPTIONS_UID = 1234;
constexpr uint32_t MINIOS_LAB_FS_OPTIONS_GID = 5678;
constexpr char MINIOS_LAB_FS_BIND_SOURCE[] = "/tmp/abi/fs-mount-point/bind-src";
constexpr char MINIOS_LAB_FS_BIND_SOURCE_FILE[] = "/tmp/abi/fs-mount-point/bind-src/value";
constexpr char MINIOS_LAB_FS_BIND_TARGET[] = "/tmp/abi/fs-bind-target";
constexpr char MINIOS_LAB_FS_BIND_TARGET_FILE[] = "/tmp/abi/fs-bind-target/value";
constexpr char MINIOS_LAB_FS_BIND_TARGET_NEW[] = "/tmp/abi/fs-bind-target/new-value";
constexpr char MINIOS_LAB_FS_BIND_FILE_SOURCE[] = "/tmp/abi/fs-mount-point/bind-file-src";
constexpr char MINIOS_LAB_FS_BIND_FILE_TARGET[] = "/tmp/abi/fs-mount-point/bind-file-target";
constexpr char MINIOS_LAB_FS_BIND_FILE_WRITTEN[] = "file-bound";
constexpr char MINIOS_LAB_FS_BIND_TREE[] = "/tmp/abi/fs-mount-point/bind-tree";
constexpr char MINIOS_LAB_FS_BIND_TREE_SOURCE[] = "/tmp/abi/fs-mount-point/bind-tree/src";
constexpr char MINIOS_LAB_FS_BIND_TREE_NESTED[] = "/tmp/abi/fs-mount-point/bind-tree/src/nested";
constexpr char MINIOS_LAB_FS_BIND_TREE_VALUE[] = "/tmp/abi/fs-mount-point/bind-tree/src/nested/value";
constexpr char MINIOS_LAB_FS_BIND_TREE_NESTED_NEW[] = "/tmp/abi/fs-mount-point/bind-tree/src/nested/new";
constexpr char MINIOS_LAB_FS_BIND_TREE_REC_NESTED_NEW[] = "/tmp/abi/fs-mount-point/bind-tree/rec/nested/new";
constexpr char MINIOS_LAB_FS_BIND_TREE_SOURCE_TOP[] = "/tmp/abi/fs-mount-point/bind-tree/src/top";
constexpr char MINIOS_LAB_FS_BIND_TREE_NONREC[] = "/tmp/abi/fs-mount-point/bind-tree/nonrec";
constexpr char MINIOS_LAB_FS_BIND_TREE_NONREC_NESTED[] = "/tmp/abi/fs-mount-point/bind-tree/nonrec/nested";
constexpr char MINIOS_LAB_FS_BIND_TREE_NONREC_VALUE[] = "/tmp/abi/fs-mount-point/bind-tree/nonrec/nested/value";
constexpr char MINIOS_LAB_FS_BIND_TREE_REC[] = "/tmp/abi/fs-mount-point/bind-tree/rec";
constexpr char MINIOS_LAB_FS_BIND_TREE_REC_TOP[] = "/tmp/abi/fs-mount-point/bind-tree/rec/top";
constexpr char MINIOS_LAB_FS_BIND_TREE_REC_NESTED[] = "/tmp/abi/fs-mount-point/bind-tree/rec/nested";
constexpr char MINIOS_LAB_FS_BIND_TREE_REC_VALUE[] = "/tmp/abi/fs-mount-point/bind-tree/rec/nested/value";
constexpr char MINIOS_LAB_FS_MOVE_SOURCE[] = "/tmp/abi/fs-move-source";
constexpr char MINIOS_LAB_FS_MOVE_SOURCE_CHILD[] = "/tmp/abi/fs-move-source/child";
constexpr char MINIOS_LAB_FS_MOVE_SOURCE_CHILD_VALUE[] = "/tmp/abi/fs-move-source/child/value";
constexpr char MINIOS_LAB_FS_MOVE_SOURCE_TOP[] = "/tmp/abi/fs-move-source/top";
constexpr char MINIOS_LAB_FS_MOVE_PARENT[] = "/tmp/abi/fs-move-parent";
constexpr char MINIOS_LAB_FS_MOVE_TARGET[] = "/tmp/abi/fs-move-parent/target";
constexpr char MINIOS_LAB_FS_MOVE_TARGET_CHILD[] = "/tmp/abi/fs-move-parent/target/child";
constexpr char MINIOS_LAB_FS_MOVE_TARGET_CHILD_VALUE[] = "/tmp/abi/fs-move-parent/target/child/value";
constexpr char MINIOS_LAB_FS_MOVE_TARGET_TOP[] = "/tmp/abi/fs-move-parent/target/top";
constexpr char MINIOS_LAB_FS_UNBIND_POINT[] = "/tmp/abi/fs-unbindable";
constexpr char MINIOS_LAB_FS_UNBIND_SUB[] = "/tmp/abi/fs-unbindable/sub";
constexpr char MINIOS_LAB_FS_UNBIND_TARGET[] = "/tmp/abi/fs-unbindable-target";
constexpr char MINIOS_LAB_FS_PROP_POINT[] = "/tmp/abi/fs-prop";
constexpr char MINIOS_LAB_FS_PROP_CHILD[] = "/tmp/abi/fs-prop/child";
constexpr char MINIOS_LAB_FS_PROP_MARKER[] = "/tmp/abi/fs-prop/child/marker";
constexpr char MINIOS_LAB_FS_PROP_TEXT[] = "propagated";
constexpr char MINIOS_LAB_FS_PROP_PRIVATE_POINT[] = "/tmp/abi/fs-prop-private";
constexpr char MINIOS_LAB_FS_PROP_PRIVATE_CHILD[] = "/tmp/abi/fs-prop-private/child";
constexpr char MINIOS_LAB_FS_PROP_PRIVATE_MARKER[] = "/tmp/abi/fs-prop-private/child/marker";
constexpr char MINIOS_LAB_FS_PROP_SLAVE_POINT[] = "/tmp/abi/fs-prop-slave";
constexpr char MINIOS_LAB_FS_PROP_SLAVE_FROM_PARENT[] = "/tmp/abi/fs-prop-slave/from-parent";
constexpr char MINIOS_LAB_FS_PROP_SLAVE_FROM_PARENT_FILE[] = "/tmp/abi/fs-prop-slave/from-parent/value";
constexpr char MINIOS_LAB_FS_PROP_SLAVE_FROM_CHILD[] = "/tmp/abi/fs-prop-slave/from-child";
constexpr char MINIOS_LAB_FS_PROP_SLAVE_FROM_CHILD_FILE[] = "/tmp/abi/fs-prop-slave/from-child/value";
constexpr char MINIOS_LAB_FS_PROP_SLAVE_PARENT_TEXT[] = "slave-parent";
constexpr char MINIOS_LAB_FS_PROP_SLAVE_CHILD_TEXT[] = "slave-child";
constexpr char MINIOS_LAB_FS_PROP_CROSS_ROOT[] = "/tmp/abi/fs-prop-cross";
constexpr char MINIOS_LAB_FS_PROP_CROSS_CHILD[] = "/tmp/abi/fs-prop-cross/child";
constexpr char MINIOS_LAB_FS_PROP_CROSS_MARKER[] = "/tmp/abi/fs-prop-cross/child/marker";
constexpr char MINIOS_LAB_FS_PROP_CROSS_PEER[] = "/tmp/abi/fs-prop-cross-peer";
constexpr char MINIOS_LAB_FS_PROP_CROSS_PEER_CHILD[] = "/tmp/abi/fs-prop-cross-peer/child";
constexpr char MINIOS_LAB_FS_PROP_CROSS_PEER_MARKER[] = "/tmp/abi/fs-prop-cross-peer/child/marker";
constexpr char MINIOS_LAB_FS_PROP_CROSS_TEXT[] = "cross-path";
constexpr char MINIOS_LAB_FS_PROP_SUB_ROOT[] = "/tmp/abi/fs-prop-subroot";
constexpr char MINIOS_LAB_FS_PROP_SUB_DIR[] = "/tmp/abi/fs-prop-subroot/sub";
constexpr char MINIOS_LAB_FS_PROP_SUB_CHILD[] = "/tmp/abi/fs-prop-subroot/sub/child";
constexpr char MINIOS_LAB_FS_PROP_SUB_MARKER[] = "/tmp/abi/fs-prop-subroot/sub/child/marker";
constexpr char MINIOS_LAB_FS_PROP_SUB_PEER[] = "/tmp/abi/fs-prop-subpeer";
constexpr char MINIOS_LAB_FS_PROP_SUB_PEER_MARKER[] = "/tmp/abi/fs-prop-subpeer/child/marker";
constexpr char MINIOS_LAB_FS_PROP_SUB_TEXT[] = "subdir-path";
constexpr char MINIOS_LAB_FS_PROP_MOVE_ROOT[] = "/tmp/abi/fs-prop-move-shared";
constexpr char MINIOS_LAB_FS_PROP_MOVE_CHILD[] = "/tmp/abi/fs-prop-move-shared/child";
constexpr char MINIOS_LAB_FS_PROP_MOVE_MARKER[] = "/tmp/abi/fs-prop-move-shared/child/marker";
constexpr char MINIOS_LAB_FS_PROP_MOVE_TARGET[] = "/tmp/abi/fs-prop-move-shared-target";
constexpr char MINIOS_LAB_FS_PROP_MOVE_TARGET_MARKER[] = "/tmp/abi/fs-prop-move-shared-target/child/marker";
constexpr char MINIOS_LAB_FS_PROP_MOVE_TEXT[] = "moved-shared";
constexpr char MINIOS_LAB_FS_PROP_MIX_ROOT[] = "/tmp/abi/fs-prop-mix-shared";
constexpr char MINIOS_LAB_FS_PROP_MIX_CHILD[] = "/tmp/abi/fs-prop-mix-shared/child";
constexpr char MINIOS_LAB_FS_PROP_MIX_MARKER[] = "/tmp/abi/fs-prop-mix-shared/child/marker";
constexpr char MINIOS_LAB_FS_PROP_MIX_PEER[] = "/tmp/abi/fs-prop-mix-peer";
constexpr char MINIOS_LAB_FS_PROP_MIX_PEER_CHILD[] = "/tmp/abi/fs-prop-mix-peer/child";
constexpr char MINIOS_LAB_FS_PROP_MIX_PEER_MARKER[] = "/tmp/abi/fs-prop-mix-peer/child/marker";
constexpr char MINIOS_LAB_FS_PROP_MIX_TEXT[] = "mixed-shared-slave";
constexpr char MINIOS_LAB_FS_PROP_REC_ROOT[] = "/tmp/abi/fs-prop-rec-root";
constexpr char MINIOS_LAB_FS_PROP_REC_NESTED[] = "/tmp/abi/fs-prop-rec-root/nested";
constexpr char MINIOS_LAB_FS_PROP_REC_DEEP[] = "/tmp/abi/fs-prop-rec-root/nested/deep";
constexpr char MINIOS_LAB_FS_PROP_REC_MARKER[] = "/tmp/abi/fs-prop-rec-root/nested/deep/marker";
constexpr char MINIOS_LAB_FS_PROP_REC_COPY[] = "/tmp/abi/fs-prop-rec-copy";
constexpr char MINIOS_LAB_FS_PROP_REC_COPY_DEEP[] = "/tmp/abi/fs-prop-rec-copy/nested/deep";
constexpr char MINIOS_LAB_FS_PROP_REC_COPY_MARKER[] = "/tmp/abi/fs-prop-rec-copy/nested/deep/marker";
constexpr char MINIOS_LAB_FS_PROP_REC_TEXT[] = "recursive-nested";
constexpr char MINIOS_LAB_FS_UMOUNT_CONTROL_POINT[] = "/tmp/abi/fs-umount-control";
constexpr char MINIOS_LAB_FS_UMOUNT_CONTROL_PROBE[] = "/tmp/abi/fs-umount-control/probe";
constexpr char MINIOS_LAB_FS_UMOUNT_CONTROL_TEXT[] = "umount-control";
constexpr uint32_t MINIOS_LAB_FS_PROP_CROSS_RETURN_BASE = 100;
constexpr uint32_t MINIOS_LAB_FS_PROP_SUB_RETURN_BASE = 130;
constexpr uint32_t MINIOS_LAB_FS_PROP_MOVE_RETURN_BASE = 140;
constexpr uint32_t MINIOS_LAB_FS_PROP_MIX_RETURN_BASE = 150;
constexpr uint32_t MINIOS_LAB_FS_PROP_REC_RETURN_BASE = 160;
constexpr uint32_t MINIOS_LAB_FS_UMOUNT_RETURN_BASE = 170;
constexpr key_t MINIOS_LAB_FS_IPC_KEY = 0x49504331;
constexpr long MINIOS_LAB_FS_IPC_ROOT_TYPE = 1;
constexpr long MINIOS_LAB_FS_IPC_CHILD_TYPE = 7;
constexpr long MINIOS_LAB_FS_IPC_REPLY_TYPE = 2;
constexpr long MINIOS_LAB_FS_IPC_PRIVATE_TYPE = 8;
constexpr char MINIOS_LAB_FS_IPC_ROOT_TEXT[] = "root-parent";
constexpr char MINIOS_LAB_FS_IPC_CHILD_TEXT[] = "ipc-child";
constexpr char MINIOS_LAB_FS_IPC_REPLY_TEXT[] = "from-child";
constexpr char MINIOS_LAB_FS_IPC_PRIVATE_TEXT[] = "ipc-own";
constexpr uint16_t MINIOS_LAB_FS_NET_PORT = 39555;
struct LabIpcMessage {
    long type;
    char text[64];
};
struct LabUtsName {
    char sysname[MINIOS_LAB_FS_UTS_FIELD_BYTES];
    char nodename[MINIOS_LAB_FS_UTS_FIELD_BYTES];
    char release[MINIOS_LAB_FS_UTS_FIELD_BYTES];
    char version[MINIOS_LAB_FS_UTS_FIELD_BYTES];
    char machine[MINIOS_LAB_FS_UTS_FIELD_BYTES];
    char domainname[MINIOS_LAB_FS_UTS_FIELD_BYTES];
};

bool pipe_write_byte(int fd) {
    const char value = 'x';
    return write(fd, &value, 1) == 1;
}

bool pipe_read_byte(int fd) {
    char value = 0;
    return read(fd, &value, 1) == 1;
}

bool parse_map_triples(const char* text, uint64_t* values, size_t line_count) {
    const char* p = text;
    for (size_t line = 0; line < line_count; ++line) {
        for (size_t column = 0; column < 3; ++column) {
            while (*p == ' ' || *p == '\t') {
                ++p;
            }
            if (*p < '0' || *p > '9') {
                return false;
            }
            uint64_t value = 0;
            while (*p >= '0' && *p <= '9') {
                value = value * 10 + static_cast<uint64_t>(*p - '0');
                ++p;
            }
            values[line * 3 + column] = value;
        }
        while (*p == ' ' || *p == '\t') {
            ++p;
        }
        if (*p == '\r') {
            ++p;
        }
        if (*p == '\n') {
            ++p;
            continue;
        }
        if (*p == '\0' && line + 1 == line_count) {
            return true;
        }
        return false;
    }
    while (*p == ' ' || *p == '\t') {
        ++p;
    }
    while (*p == '\n' || *p == '\r') {
        ++p;
    }
    return *p == '\0';
}

bool map_entry_equals(const uint64_t* triples, uint64_t inside, uint64_t outside, uint64_t count) {
    if (triples[0] != inside) {
        return false;
    }
    if (triples[1] != outside) {
        return false;
    }
    return triples[2] == count;
}

bool status_fields_all_equal(const char* text, const char* key, size_t count, uint64_t expected) {
    char value[256]{};
    if (!status_line(text, key, value, sizeof(value))) {
        return false;
    }
    uint64_t numbers[4]{};
    if (!parse_status_numbers(value, numbers, count)) {
        return false;
    }
    for (size_t i = 0; i < count; ++i) {
        if (numbers[i] != expected) {
            return false;
        }
    }
    return true;
}

bool status_capability_equals(const char* text, const char* key, uint64_t expected) {
    char value[256]{};
    if (!status_line(text, key, value, sizeof(value))) {
        return false;
    }
    uint64_t parsed = 0;
    return parse_status_hex(value, parsed) && parsed == expected;
}

int32_t userns_mapped_child(int ready_fd, int go_fd) {
    if (syscall(SYS_unshare, MINIOS_LAB_FS_USERNS_NEWUSER_FLAG) != 0) {
        return 1;
    }
    if (getuid() != static_cast<uid_t>(MINIOS_LAB_FS_USERNS_OVERFLOW_ID)) {
        return 2;
    }
    if (geteuid() != static_cast<uid_t>(MINIOS_LAB_FS_USERNS_OVERFLOW_ID)) {
        return 2;
    }
    if (getgid() != static_cast<gid_t>(MINIOS_LAB_FS_USERNS_OVERFLOW_ID)) {
        return 2;
    }
    if (getegid() != static_cast<gid_t>(MINIOS_LAB_FS_USERNS_OVERFLOW_ID)) {
        return 2;
    }
    char buffer[2048]{};
    size_t length = 0;
    if (!read_status_text("/proc/self/status", buffer, sizeof(buffer), length)) {
        return 3;
    }
    if (!status_fields_all_equal(buffer, "Uid:", 4, MINIOS_LAB_FS_USERNS_OVERFLOW_ID)) {
        return 4;
    }
    if (!status_capability_equals(buffer, "CapEff:", MINIOS_LAB_FS_USERNS_CAP_FULL)) {
        return 5;
    }
    if (!pipe_write_byte(ready_fd)) {
        return 6;
    }
    if (!pipe_read_byte(go_fd)) {
        return 7;
    }
    if (getuid() != 1000 || geteuid() != 1000) {
        return 8;
    }
    if (getgid() != 1000 || getegid() != 1000) {
        return 8;
    }
    uint32_t ids[3]{};
    if (getresuid(&ids[0], &ids[1], &ids[2]) != 0) {
        return 9;
    }
    for (size_t i = 0; i < 3; ++i) {
        if (ids[i] != 1000) {
            return 9;
        }
    }
    if (getresgid(&ids[0], &ids[1], &ids[2]) != 0) {
        return 10;
    }
    for (size_t i = 0; i < 3; ++i) {
        if (ids[i] != 1000) {
            return 10;
        }
    }
    if (!read_status_text("/proc/self/status", buffer, sizeof(buffer), length)) {
        return 11;
    }
    if (!status_fields_all_equal(buffer, "Uid:", 4, 1000)) {
        return 12;
    }
    if (!status_fields_all_equal(buffer, "Gid:", 4, 1000)) {
        return 12;
    }
    if (!status_capability_equals(buffer, "CapPrm:", MINIOS_LAB_FS_USERNS_CAP_FULL)) {
        return 13;
    }
    if (!status_capability_equals(buffer, "CapEff:", MINIOS_LAB_FS_USERNS_CAP_FULL)) {
        return 13;
    }
    if (!status_capability_equals(buffer, "CapBnd:", MINIOS_LAB_FS_USERNS_CAP_FULL)) {
        return 13;
    }
    char map_path[64]{};
    if (!format_pid_subpath(map_path, sizeof(map_path), static_cast<uint32_t>(getpid()), "/uid_map")) {
        return 14;
    }
    if (!read_status_text(map_path, buffer, sizeof(buffer), length)) {
        return 15;
    }
    uint64_t triples[6]{};
    if (!parse_map_triples(buffer, triples, 2)) {
        return 16;
    }
    if (!map_entry_equals(triples, 1000, 0, 1)) {
        return 17;
    }
    if (!map_entry_equals(triples + 3, 2000, 1, 1)) {
        return 17;
    }
    if (!read_status_text("/proc/self/gid_map", buffer, sizeof(buffer), length)) {
        return 18;
    }
    if (!parse_map_triples(buffer, triples, 2)) {
        return 19;
    }
    if (!map_entry_equals(triples, 1000, 0, 1)) {
        return 20;
    }
    if (!map_entry_equals(triples + 3, 2000, 1, 1)) {
        return 20;
    }
    if (!read_status_text("/proc/self/setgroups", buffer, sizeof(buffer), length)) {
        return 21;
    }
    if (strncmp(buffer, "allow", 5) != 0) {
        return 22;
    }
    struct stat info{};
    if (stat(MINIOS_LAB_FS_USERNS_OWNED_PATH, &info) != 0) {
        return 23;
    }
    if (info.st_uid != 1000 || info.st_gid != 1000) {
        return 24;
    }
    auto fd = open(MINIOS_LAB_FS_USERNS_OWNED_PATH, O_RDONLY);
    if (fd < 0) {
        return 25;
    }
    close(fd);
    if (stat(MINIOS_LAB_FS_USERNS_OTHER_PATH, &info) != 0) {
        return 26;
    }
    if (info.st_uid != 2000 || info.st_gid != 2000) {
        return 27;
    }
    fd = open(MINIOS_LAB_FS_USERNS_OTHER_PATH, O_RDONLY);
    if (fd < 0) {
        return 28;
    }
    close(fd);
    if (stat(MINIOS_LAB_FS_USERNS_UNMAPPED_PATH, &info) != 0) {
        return 29;
    }
    if (info.st_uid != MINIOS_LAB_FS_USERNS_OVERFLOW_ID) {
        return 30;
    }
    if (info.st_gid != MINIOS_LAB_FS_USERNS_OVERFLOW_ID) {
        return 30;
    }
    fd = open(MINIOS_LAB_FS_USERNS_UNMAPPED_PATH, O_RDONLY);
    if (fd >= 0) {
        close(fd);
        return 31;
    }
    if (errno != EACCES) {
        return 32;
    }
    fd = open(MINIOS_LAB_FS_USERNS_CREATED_PATH, O_CREAT | O_RDWR | O_TRUNC, 0600);
    if (fd < 0) {
        return 33;
    }
    if (!write_text(fd, "mapped")) {
        close(fd);
        return 34;
    }
    close(fd);
    if (stat(MINIOS_LAB_FS_USERNS_CREATED_PATH, &info) != 0) {
        return 35;
    }
    if (info.st_uid != 1000 || info.st_gid != 1000) {
        return 36;
    }
    if (chown(MINIOS_LAB_FS_USERNS_CREATED_PATH, 2000, 1000) != 0) {
        return 37;
    }
    if (stat(MINIOS_LAB_FS_USERNS_CREATED_PATH, &info) != 0) {
        return 38;
    }
    if (info.st_uid != 2000 || info.st_gid != 1000) {
        return 39;
    }
    if (chown(MINIOS_LAB_FS_USERNS_CREATED_PATH, 3000, 1000) != -1 || errno != EINVAL) {
        return 40;
    }
    if (!write_text_to_path_errno("/proc/self/uid_map", "0 0 1\n", EPERM)) {
        return 41;
    }
    gid_t group = 2000;
    if (setgroups(1, &group) != 0) {
        return 42;
    }
    gid_t listed{};
    if (getgroups(1, &listed) != 1) {
        return 43;
    }
    if (listed != group) {
        return 44;
    }
    if (setresuid(2000, 2000, 2000) != 0) {
        return 45;
    }
    if (getuid() != 2000 || geteuid() != 2000) {
        return 46;
    }
    if (getresuid(&ids[0], &ids[1], &ids[2]) != 0) {
        return 47;
    }
    for (size_t i = 0; i < 3; ++i) {
        if (ids[i] != 2000) {
            return 48;
        }
    }
    return 0;
}

int32_t userns_self_child() {
    if (syscall(SYS_unshare, MINIOS_LAB_FS_USERNS_NEWUSER_FLAG) != 0) {
        return 1;
    }
    if (getuid() != static_cast<uid_t>(MINIOS_LAB_FS_USERNS_OVERFLOW_ID)) {
        return 2;
    }
    if (!write_text_to_path("/proc/self/uid_map", "0 0 1\n")) {
        return 3;
    }
    if (getuid() != 0 || geteuid() != 0) {
        return 4;
    }
    if (!write_text_to_path("/proc/self/setgroups", "deny\n")) {
        return 5;
    }
    if (!write_text_to_path("/proc/self/gid_map", "0 0 1\n")) {
        return 6;
    }
    if (getgid() != 0 || getegid() != 0) {
        return 7;
    }
    gid_t group = 0;
    if (setgroups(1, &group) != -1 || errno != EPERM) {
        return 8;
    }
    if (!write_text_to_path_errno("/proc/self/setgroups", "allow\n", EPERM)) {
        return 9;
    }
    char buffer[2048]{};
    size_t length = 0;
    if (!read_status_text("/proc/self/uid_map", buffer, sizeof(buffer), length)) {
        return 10;
    }
    uint64_t triples[3]{};
    if (!parse_map_triples(buffer, triples, 1)) {
        return 11;
    }
    if (!map_entry_equals(triples, 0, 0, 1)) {
        return 12;
    }
    if (!read_status_text("/proc/self/setgroups", buffer, sizeof(buffer), length)) {
        return 13;
    }
    if (strncmp(buffer, "deny", 4) != 0) {
        return 14;
    }
    return 0;
}

int32_t userns_cloned_child(int ready_fd, int go_fd) {
    if (getuid() != static_cast<uid_t>(MINIOS_LAB_FS_USERNS_OVERFLOW_ID)) {
        return 50;
    }
    if (getgid() != static_cast<gid_t>(MINIOS_LAB_FS_USERNS_OVERFLOW_ID)) {
        return 50;
    }
    char buffer[2048]{};
    size_t length = 0;
    if (!read_status_text("/proc/self/status", buffer, sizeof(buffer), length)) {
        return 51;
    }
    if (!status_fields_all_equal(buffer, "Uid:", 4, MINIOS_LAB_FS_USERNS_OVERFLOW_ID)) {
        return 52;
    }
    if (!status_capability_equals(buffer, "CapEff:", MINIOS_LAB_FS_USERNS_CAP_FULL)) {
        return 53;
    }
    if (!pipe_write_byte(ready_fd)) {
        return 54;
    }
    if (!pipe_read_byte(go_fd)) {
        return 55;
    }
    if (getuid() != 3000 || geteuid() != 3000) {
        return 56;
    }
    if (getgid() != 3000 || getegid() != 3000) {
        return 56;
    }
    const auto grandchild = fork();
    if (grandchild < 0) {
        return 57;
    }
    if (!grandchild) {
        if (getuid() != 3000 || geteuid() != 3000) {
            _exit(1);
        }
        if (getgid() != 3000 || getegid() != 3000) {
            _exit(2);
        }
        _exit(0);
    }
    int32_t grandchild_status = 0;
    if (waitpid(grandchild, &grandchild_status, 0) != grandchild) {
        return 58;
    }
    if (!WIFEXITED(grandchild_status) || WEXITSTATUS(grandchild_status) != 0) {
        return 59;
    }
    char map_path[64]{};
    if (!format_pid_subpath(map_path, sizeof(map_path), static_cast<uint32_t>(getpid()), "/uid_map")) {
        return 60;
    }
    if (!read_status_text(map_path, buffer, sizeof(buffer), length)) {
        return 61;
    }
    uint64_t triples[3]{};
    if (!parse_map_triples(buffer, triples, 1)) {
        return 62;
    }
    if (!map_entry_equals(triples, 3000, 0, 1)) {
        return 63;
    }
    const auto fd = open(MINIOS_LAB_FS_USERNS_CLONED_PATH, O_CREAT | O_RDWR | O_TRUNC, 0600);
    if (fd < 0) {
        return 64;
    }
    if (!write_text(fd, "cloned")) {
        close(fd);
        return 65;
    }
    close(fd);
    struct stat info{};
    if (stat(MINIOS_LAB_FS_USERNS_CLONED_PATH, &info) != 0) {
        return 66;
    }
    if (info.st_uid != 3000 || info.st_gid != 3000) {
        return 67;
    }
    if (!write_text_to_path_errno("/proc/self/uid_map", "0 0 1\n", EPERM)) {
        return 68;
    }
    return 0;
}

bool userns_ids_equal(uint32_t expected) {
    if (getuid() != expected || geteuid() != expected) {
        return false;
    }
    if (getgid() != expected || getegid() != expected) {
        return false;
    }
    return true;
}

int32_t userns_setns_owner(int ready_fd, int go_fd, int done_fd) {
    if (syscall(SYS_unshare, MINIOS_LAB_FS_USERNS_NEWUSER_FLAG) != 0) {
        return 1;
    }
    if (!pipe_write_byte(ready_fd)) {
        return 2;
    }
    if (!pipe_read_byte(go_fd)) {
        return 3;
    }
    if (!userns_ids_equal(4000)) {
        return 4;
    }
    if (!pipe_write_byte(ready_fd)) {
        return 5;
    }
    if (!pipe_read_byte(done_fd)) {
        return 6;
    }
    return 0;
}

bool valid_ns_link(const char* text, const char* prefix) {
    const auto prefix_length = strlen(prefix);
    if (strncmp(text, prefix, prefix_length) != 0) {
        return false;
    }
    const auto* p = text + prefix_length;
    if (*p < '0' || *p > '9') {
        return false;
    }
    while (*p >= '0' && *p <= '9') {
        ++p;
    }
    return *p == ']' && p[1] == '\0';
}

bool valid_user_ns_link(const char* text) {
    constexpr char MINIOS_LAB_FS_PROC_NS_USER_PREFIX[] = "user:[";
    return valid_ns_link(text, MINIOS_LAB_FS_PROC_NS_USER_PREFIX);
}

bool valid_mnt_ns_link(const char* text) {
    constexpr char MINIOS_LAB_FS_PROC_NS_MNT_PREFIX[] = "mnt:[";
    return valid_ns_link(text, MINIOS_LAB_FS_PROC_NS_MNT_PREFIX);
}

bool valid_uts_ns_link(const char* text) {
    constexpr char MINIOS_LAB_FS_PROC_NS_UTS_PREFIX[] = "uts:[";
    return valid_ns_link(text, MINIOS_LAB_FS_PROC_NS_UTS_PREFIX);
}

bool valid_ipc_ns_link(const char* text) {
    constexpr char MINIOS_LAB_FS_PROC_NS_IPC_PREFIX[] = "ipc:[";
    return valid_ns_link(text, MINIOS_LAB_FS_PROC_NS_IPC_PREFIX);
}

bool valid_net_ns_link(const char* text) {
    constexpr char MINIOS_LAB_FS_PROC_NS_NET_PREFIX[] = "net:[";
    return valid_ns_link(text, MINIOS_LAB_FS_PROC_NS_NET_PREFIX);
}

bool valid_time_ns_link(const char* text) {
    constexpr char MINIOS_LAB_FS_PROC_NS_TIME_PREFIX[] = "time:[";
    return valid_ns_link(text, MINIOS_LAB_FS_PROC_NS_TIME_PREFIX);
}

bool valid_cgroup_ns_link(const char* text) {
    constexpr char MINIOS_LAB_FS_PROC_NS_CGROUP_PREFIX[] = "cgroup:[";
    return valid_ns_link(text, MINIOS_LAB_FS_PROC_NS_CGROUP_PREFIX);
}

bool valid_pid_ns_link(const char* text) {
    constexpr char MINIOS_LAB_FS_PROC_NS_PID_PREFIX[] = "pid:[";
    return valid_ns_link(text, MINIOS_LAB_FS_PROC_NS_PID_PREFIX);
}

bool readlink_text(const char* path, char* out, size_t capacity);

struct LabNamespaceLinks {
    char user[64]{};
    char mnt[64]{};
    char uts[64]{};
    char ipc[64]{};
    char net[64]{};
    char pid[64]{};
    char time[64]{};
    char cgroup[64]{};
};

bool read_namespace_links(LabNamespaceLinks& links) {
    if (!readlink_text("/proc/self/ns/user", links.user, sizeof(links.user))) {
        return false;
    }
    if (!readlink_text("/proc/self/ns/mnt", links.mnt, sizeof(links.mnt))) {
        return false;
    }
    if (!readlink_text("/proc/self/ns/uts", links.uts, sizeof(links.uts))) {
        return false;
    }
    if (!readlink_text("/proc/self/ns/ipc", links.ipc, sizeof(links.ipc))) {
        return false;
    }
    if (!readlink_text("/proc/self/ns/net", links.net, sizeof(links.net))) {
        return false;
    }
    if (!readlink_text("/proc/self/ns/pid", links.pid, sizeof(links.pid))) {
        return false;
    }
    if (!readlink_text("/proc/self/ns/time", links.time, sizeof(links.time))) {
        return false;
    }
    return readlink_text("/proc/self/ns/cgroup", links.cgroup, sizeof(links.cgroup));
}

bool namespace_links_equal(const LabNamespaceLinks& left, const LabNamespaceLinks& right) {
    if (strcmp(left.user, right.user) != 0 || strcmp(left.mnt, right.mnt) != 0) {
        return false;
    }
    if (strcmp(left.uts, right.uts) != 0 || strcmp(left.ipc, right.ipc) != 0) {
        return false;
    }
    if (strcmp(left.net, right.net) != 0 || strcmp(left.pid, right.pid) != 0) {
        return false;
    }
    return strcmp(left.time, right.time) == 0 && strcmp(left.cgroup, right.cgroup) == 0;
}

bool clone_namespace_links_valid(const LabNamespaceLinks& links) {
    if (!valid_user_ns_link(links.user) || !valid_mnt_ns_link(links.mnt)) {
        return false;
    }
    if (!valid_uts_ns_link(links.uts) || !valid_ipc_ns_link(links.ipc)) {
        return false;
    }
    if (!valid_net_ns_link(links.net) || !valid_pid_ns_link(links.pid)) {
        return false;
    }
    if (!valid_time_ns_link(links.time) || !valid_cgroup_ns_link(links.cgroup)) {
        return false;
    }
    if (strcmp(links.user, MINIOS_LAB_FS_USERNS_ROOT_USER_LINK) == 0) {
        return false;
    }
    if (strcmp(links.mnt, MINIOS_LAB_FS_USERNS_ROOT_MNT_LINK) == 0) {
        return false;
    }
    if (strcmp(links.uts, MINIOS_LAB_FS_USERNS_ROOT_UTS_LINK) == 0) {
        return false;
    }
    if (strcmp(links.ipc, MINIOS_LAB_FS_USERNS_ROOT_IPC_LINK) == 0) {
        return false;
    }
    if (strcmp(links.net, MINIOS_LAB_FS_USERNS_ROOT_NET_LINK) == 0) {
        return false;
    }
    if (strcmp(links.pid, MINIOS_LAB_FS_USERNS_ROOT_PID_LINK) == 0) {
        return false;
    }
    if (strcmp(links.cgroup, MINIOS_LAB_FS_USERNS_ROOT_CGROUP_LINK) == 0) {
        return false;
    }
    return strcmp(links.time, MINIOS_LAB_FS_USERNS_ROOT_TIME_LINK) == 0;
}

bool cgroup_view_ok() {
    const auto fd = open("/proc/self/cgroup", O_RDONLY);
    if (fd < 0) {
        return false;
    }
    char buffer[256]{};
    const auto count = read(fd, buffer, sizeof(buffer) - 1);
    close(fd);
    if (count < 0) {
        return false;
    }
    if (count == 0) {
        return true;
    }
    return count >= 4 && memcmp(buffer, "0::/", 4) == 0;
}

bool read_clock_ns(clockid_t clock, int64_t& out) {
    timespec value{};
    if (clock_gettime(clock, &value) != 0) {
        return false;
    }
    out = static_cast<int64_t>(value.tv_sec) * MINIOS_LAB_FS_TIME_NS_PER_SECOND + value.tv_nsec;
    return true;
}

bool parse_uptime_seconds(const char* text, uint64_t& out) {
    if (!text) {
        return false;
    }
    if (*text < '0' || *text > '9') {
        return false;
    }
    uint64_t value = 0;
    const char* cursor = text;
    while (*cursor >= '0' && *cursor <= '9') {
        value = value * 10 + static_cast<uint64_t>(*cursor - '0');
        ++cursor;
    }
    out = value;
    return *cursor == '.';
}

bool time_offsets_text_matches(const char* text) {
    if (!strstr(text, "monotonic") || !strstr(text, "1000000")) {
        return false;
    }
    if (!strstr(text, "500000000") || !strstr(text, "boottime")) {
        return false;
    }
    return strstr(text, "2000000") != nullptr;
}

int32_t userns_setns_joiner(uint32_t owner_pid) {
    char ns_path[64]{};
    if (!format_pid_subpath(ns_path, sizeof(ns_path), owner_pid, "/ns/user")) {
        return 1;
    }
    char root_link[64]{};
    const auto root_link_length = readlink("/proc/self/ns/user", root_link, sizeof(root_link) - 1);
    if (root_link_length <= 0) {
        return 21;
    }
    root_link[root_link_length] = '\0';
    if (!valid_user_ns_link(root_link)) {
        return 22;
    }
    char target_link[64]{};
    const auto target_link_length = readlink(ns_path, target_link, sizeof(target_link) - 1);
    if (target_link_length <= 0) {
        return 23;
    }
    target_link[target_link_length] = '\0';
    if (!valid_user_ns_link(target_link)) {
        return 24;
    }
    if (strcmp(root_link, target_link) == 0) {
        return 25;
    }
    const auto target_fd = open(ns_path, O_RDONLY);
    if (target_fd < 0) {
        return 2;
    }
    const auto root_fd = open("/proc/self/ns/user", O_RDONLY);
    if (root_fd < 0) {
        close(target_fd);
        return 3;
    }
    const auto regular_fd = open(MINIOS_LAB_FS_USERNS_OWNED_PATH, O_RDONLY);
    if (regular_fd < 0) {
        close(target_fd);
        close(root_fd);
        return 4;
    }
    if (syscall(SYS_setns, regular_fd, MINIOS_LAB_FS_USERNS_NEWUSER_FLAG) != -1 || errno != EINVAL) {
        close(target_fd);
        close(root_fd);
        close(regular_fd);
        return 5;
    }
    if (syscall(SYS_setns, target_fd, MINIOS_LAB_FS_USERNS_NEWUSER_FLAG) != 0) {
        close(target_fd);
        close(root_fd);
        close(regular_fd);
        return 6;
    }
    if (!userns_ids_equal(4000)) {
        close(target_fd);
        close(root_fd);
        close(regular_fd);
        return 7;
    }
    char buffer[2048]{};
    size_t length = 0;
    if (!read_status_text("/proc/self/status", buffer, sizeof(buffer), length)) {
        close(target_fd);
        close(root_fd);
        close(regular_fd);
        return 8;
    }
    if (!status_fields_all_equal(buffer, "Uid:", 4, 4000)) {
        close(target_fd);
        close(root_fd);
        close(regular_fd);
        return 9;
    }
    if (!status_fields_all_equal(buffer, "Gid:", 4, 4000)) {
        close(target_fd);
        close(root_fd);
        close(regular_fd);
        return 10;
    }
    if (!status_capability_equals(buffer, "CapEff:", MINIOS_LAB_FS_USERNS_CAP_FULL)) {
        close(target_fd);
        close(root_fd);
        close(regular_fd);
        return 11;
    }
    if (!status_capability_equals(buffer, "CapPrm:", MINIOS_LAB_FS_USERNS_CAP_FULL)) {
        close(target_fd);
        close(root_fd);
        close(regular_fd);
        return 12;
    }
    if (!read_status_text("/proc/self/uid_map", buffer, sizeof(buffer), length)) {
        close(target_fd);
        close(root_fd);
        close(regular_fd);
        return 13;
    }
    uint64_t triples[3]{};
    if (!parse_map_triples(buffer, triples, 1) || !map_entry_equals(triples, 4000, 0, 1)) {
        close(target_fd);
        close(root_fd);
        close(regular_fd);
        return 14;
    }
    if (syscall(SYS_setns, target_fd, MINIOS_LAB_FS_USERNS_NEWUSER_FLAG) != -1 || errno != EINVAL) {
        close(target_fd);
        close(root_fd);
        close(regular_fd);
        return 15;
    }
    if (syscall(SYS_setns, root_fd, MINIOS_LAB_FS_USERNS_NEWUSER_FLAG) != -1 || errno != EPERM) {
        close(target_fd);
        close(root_fd);
        close(regular_fd);
        return 16;
    }
    const auto created = open(MINIOS_LAB_FS_USERNS_SETNS_PATH, O_CREAT | O_RDWR | O_TRUNC, 0600);
    if (created < 0) {
        close(target_fd);
        close(root_fd);
        close(regular_fd);
        return 17;
    }
    if (!write_text(created, "setns")) {
        close(created);
        close(target_fd);
        close(root_fd);
        close(regular_fd);
        return 18;
    }
    close(created);
    struct stat info{};
    if (stat(MINIOS_LAB_FS_USERNS_SETNS_PATH, &info) != 0) {
        close(target_fd);
        close(root_fd);
        close(regular_fd);
        return 19;
    }
    if (info.st_uid != 4000 || info.st_gid != 4000) {
        close(target_fd);
        close(root_fd);
        close(regular_fd);
        return 20;
    }
    close(target_fd);
    close(root_fd);
    close(regular_fd);
    return 0;
}

int32_t run_userns_setns() {
    unlink(MINIOS_LAB_FS_USERNS_SETNS_PATH);
    int ready[2]{};
    int go[2]{};
    int done[2]{};
    if (pipe(ready) != 0) {
        return 1;
    }
    if (pipe(go) != 0) {
        close(ready[0]);
        close(ready[1]);
        return 1;
    }
    if (pipe(done) != 0) {
        close(ready[0]);
        close(ready[1]);
        close(go[0]);
        close(go[1]);
        return 1;
    }
    const auto owner = fork();
    if (owner < 0) {
        close(ready[0]);
        close(ready[1]);
        close(go[0]);
        close(go[1]);
        close(done[0]);
        close(done[1]);
        return 2;
    }
    if (!owner) {
        close(ready[0]);
        close(go[1]);
        close(done[1]);
        _exit(userns_setns_owner(ready[1], go[0], done[0]));
    }
    close(ready[1]);
    close(go[0]);
    close(done[0]);
    int32_t result = 0;
    if (!pipe_read_byte(ready[0])) {
        result = 10;
    }
    if (!result) {
        char uid_path[64]{};
        char gid_path[64]{};
        if (!format_pid_subpath(uid_path, sizeof(uid_path), static_cast<uint32_t>(owner), "/uid_map")) {
            result = 11;
        } else if (!format_pid_subpath(gid_path, sizeof(gid_path), static_cast<uint32_t>(owner), "/gid_map")) {
            result = 11;
        } else if (!write_text_to_path(uid_path, "4000 0 1\n")) {
            result = 12;
        } else if (!write_text_to_path(gid_path, "4000 0 1\n")) {
            result = 13;
        } else if (!pipe_write_byte(go[1])) {
            result = 14;
        } else if (!pipe_read_byte(ready[0])) {
            result = 15;
        }
    }
    close(ready[0]);
    close(go[1]);
    if (!result) {
        const auto joiner = fork();
        if (joiner < 0) {
            result = 16;
        } else if (!joiner) {
            _exit(userns_setns_joiner(static_cast<uint32_t>(owner)));
        } else {
            int32_t status = 0;
            if (waitpid(joiner, &status, 0) != joiner) {
                result = 17;
            } else if (!WIFEXITED(status)) {
                result = 18;
            } else if (WEXITSTATUS(status) != 0) {
                result = 100 + WEXITSTATUS(status);
            }
        }
    }
    if (!result) {
        if (!pipe_write_byte(done[1])) {
            result = 19;
        }
    }
    close(done[1]);
    int32_t owner_status = 0;
    if (waitpid(owner, &owner_status, 0) != owner) {
        result = result ? result : 20;
    } else if (!result) {
        if (!WIFEXITED(owner_status)) {
            result = 21;
        } else if (WEXITSTATUS(owner_status) != 0) {
            result = 200 + WEXITSTATUS(owner_status);
        }
    }
    if (!result) {
        struct stat info{};
        if (stat(MINIOS_LAB_FS_USERNS_SETNS_PATH, &info) != 0) {
            result = 22;
        } else if (info.st_uid != 0 || info.st_gid != 0) {
            result = 23;
        }
    }
    unlink(MINIOS_LAB_FS_USERNS_SETNS_PATH);
    return result;
}

bool readlink_text(const char* path, char* out, size_t capacity) {
    if (!capacity) {
        return false;
    }
    const auto length = readlink(path, out, capacity - 1);
    if (length < 0 || static_cast<size_t>(length) >= capacity) {
        return false;
    }
    out[length] = '\0';
    return true;
}

int32_t pid_namespace_child() {
    if (getpid() != 1) {
        return 1;
    }
    if (getppid() != 0) {
        return 2;
    }
    char self_ns[64]{};
    if (!readlink_text("/proc/self/ns/pid", self_ns, sizeof(self_ns))) {
        return 3;
    }
    if (strncmp(self_ns, "pid:[", 5) != 0 || self_ns[strlen(self_ns) - 1] != ']') {
        return 4;
    }
    const auto grandchild = fork();
    if (grandchild < 0) {
        return 5;
    }
    if (!grandchild) {
        if (getpid() != 2) {
            _exit(6);
        }
        if (getppid() != 1) {
            _exit(7);
        }
        _exit(42);
    }
    int32_t status = 0;
    if (waitpid(grandchild, &status, 0) != grandchild) {
        return 8;
    }
    if (!WIFEXITED(status) || WEXITSTATUS(status) != 42) {
        return 9;
    }
    return 0;
}

int32_t nested_pid_level2() {
    if (getpid() != 1) {
        return 1;
    }
    if (getppid() != 0) {
        return 2;
    }
    const auto child = fork();
    if (child < 0) {
        return 3;
    }
    if (!child) {
        if (getpid() != 2) {
            _exit(4);
        }
        if (getppid() != 1) {
            _exit(5);
        }
        _exit(33);
    }
    if (child != 2) {
        return 6;
    }
    int32_t status = 0;
    if (waitpid(child, &status, 0) != child) {
        return 7;
    }
    if (!WIFEXITED(status) || WEXITSTATUS(status) != 33) {
        return 8;
    }
    return 0;
}

int32_t nested_pid_level1() {
    if (getpid() != 1) {
        return 1;
    }
    if (getppid() != 0) {
        return 2;
    }
    if (syscall(SYS_unshare, MINIOS_LAB_FS_USERNS_NEWPID_FLAG) != 0) {
        return 3;
    }
    const auto child = fork();
    if (child < 0) {
        return 4;
    }
    if (!child) {
        _exit(nested_pid_level2());
    }
    if (child != 2) {
        return 5;
    }
    int32_t status = 0;
    if (waitpid(child, &status, 0) != child) {
        return 6;
    }
    if (!WIFEXITED(status) || WEXITSTATUS(status) != 0) {
        return 7;
    }
    return 0;
}

int32_t nested_pid_root_child() {
    if (syscall(SYS_unshare, MINIOS_LAB_FS_USERNS_NEWPID_FLAG) != 0) {
        return 1;
    }
    const auto child = fork();
    if (child < 0) {
        return 2;
    }
    if (!child) {
        _exit(nested_pid_level1());
    }
    int32_t status = 0;
    if (waitpid(child, &status, 0) != child) {
        return 3;
    }
    if (!WIFEXITED(status) || WEXITSTATUS(status) != 0) {
        return 4;
    }
    return 0;
}

int32_t run_nested_pid_namespace() {
    const auto child = fork();
    if (child < 0) {
        return 1;
    }
    if (!child) {
        _exit(nested_pid_root_child());
    }
    int32_t status = 0;
    if (waitpid(child, &status, 0) != child) {
        return 2;
    }
    if (!WIFEXITED(status)) {
        return 3;
    }
    if (WEXITSTATUS(status) != 0) {
        return 100 + WEXITSTATUS(status);
    }
    return 0;
}

int32_t pid_cleanup_level1(int alive_write_fd) {
    if (getpid() != 1) {
        return 1;
    }
    int ready[2]{};
    int block[2]{};
    if (pipe(ready) != 0) {
        return 2;
    }
    if (pipe(block) != 0) {
        close(ready[0]);
        close(ready[1]);
        return 2;
    }
    const auto child = fork();
    if (child < 0) {
        close(ready[0]);
        close(ready[1]);
        close(block[0]);
        close(block[1]);
        return 3;
    }
    if (!child) {
        close(ready[0]);
        const char marker = 'R';
        if (write(ready[1], &marker, 1) != 1) {
            _exit(1);
        }
        close(ready[1]);
        char byte = 0;
        (void)read(block[0], &byte, 1);
        _exit(2);
    }
    close(ready[1]);
    close(block[0]);
    close(block[1]);
    close(alive_write_fd);
    char marker = 0;
    if (read(ready[0], &marker, 1) != 1) {
        close(ready[0]);
        return 4;
    }
    close(ready[0]);
    return 0;
}

int32_t pid_cleanup_root_child(int alive_write_fd) {
    if (syscall(SYS_unshare, MINIOS_LAB_FS_USERNS_NEWPID_FLAG) != 0) {
        return 1;
    }
    const auto child = fork();
    if (child < 0) {
        return 2;
    }
    if (!child) {
        _exit(pid_cleanup_level1(alive_write_fd));
    }
    close(alive_write_fd);
    int32_t status = 0;
    if (waitpid(child, &status, 0) != child) {
        return 3;
    }
    if (!WIFEXITED(status) || WEXITSTATUS(status) != 0) {
        return 4;
    }
    return 0;
}

int32_t run_pid1_cleanup() {
    int alive[2]{};
    if (pipe2(alive, O_NONBLOCK) != 0) {
        return 1;
    }
    const auto child = fork();
    if (child < 0) {
        close(alive[0]);
        close(alive[1]);
        return 2;
    }
    if (!child) {
        close(alive[0]);
        _exit(pid_cleanup_root_child(alive[1]));
    }
    close(alive[1]);
    int32_t status = 0;
    if (waitpid(child, &status, 0) != child) {
        close(alive[0]);
        return 4;
    }
    if (!WIFEXITED(status)) {
        close(alive[0]);
        return 5;
    }
    if (WEXITSTATUS(status) != 0) {
        close(alive[0]);
        return 100 + WEXITSTATUS(status);
    }
    bool closed = false;
    char byte = 0;
    for (int32_t attempt = 0; attempt < 500; ++attempt) {
        const auto result = read(alive[0], &byte, 1);
        if (result == 0) {
            closed = true;
            break;
        }
        if (result < 0) {
            if (errno == EAGAIN || errno == EWOULDBLOCK) {
                wait_monotonic_ns(1000000);
                continue;
            }
        }
        break;
    }
    close(alive[0]);
    return closed ? 0 : 6;
}

int32_t run_pid_namespace_setns() {
    if (!directory_has_entry("/proc/self/ns", "pid")) {
        return 1;
    }
    char root_ns[64]{};
    if (!readlink_text("/proc/self/ns/pid", root_ns, sizeof(root_ns))) {
        return 2;
    }
    if (strncmp(root_ns, "pid:[", 5) != 0 || root_ns[strlen(root_ns) - 1] != ']') {
        return 3;
    }
    const auto root_fd = open("/proc/self/ns/pid", O_RDONLY);
    if (root_fd < 0) {
        return 4;
    }
    if (syscall(SYS_setns, root_fd, MINIOS_LAB_FS_USERNS_NEWUSER_FLAG) != -1 || errno != EINVAL) {
        close(root_fd);
        return 5;
    }
    if (syscall(SYS_setns, root_fd, MINIOS_LAB_FS_USERNS_NEWPID_FLAG) != 0) {
        close(root_fd);
        return 6;
    }
    if (syscall(SYS_unshare, MINIOS_LAB_FS_USERNS_NEWPID_FLAG) != 0) {
        close(root_fd);
        return 7;
    }
    char after_unshare[64]{};
    if (!readlink_text("/proc/self/ns/pid", after_unshare, sizeof(after_unshare))) {
        close(root_fd);
        return 8;
    }
    if (strcmp(root_ns, after_unshare) != 0) {
        close(root_fd);
        return 9;
    }
    const auto parent_pid = getpid();
    const auto child = fork();
    if (child < 0) {
        close(root_fd);
        return 10;
    }
    if (!child) {
        char child_ns[64]{};
        if (!readlink_text("/proc/self/ns/pid", child_ns, sizeof(child_ns))) {
            _exit(10);
        }
        if (strcmp(child_ns, root_ns) == 0) {
            _exit(11);
        }
        _exit(pid_namespace_child());
    }
    int32_t status = 0;
    if (waitpid(child, &status, 0) != child) {
        close(root_fd);
        return 12;
    }
    if (!WIFEXITED(status) || WEXITSTATUS(status) != 0) {
        close(root_fd);
        return 13;
    }
    if (syscall(SYS_setns, root_fd, MINIOS_LAB_FS_USERNS_NEWPID_FLAG) != 0) {
        close(root_fd);
        return 14;
    }
    const auto second = fork();
    if (second < 0) {
        close(root_fd);
        return 15;
    }
    if (!second) {
        if (getpid() == 1) {
            _exit(16);
        }
        if (getppid() != parent_pid) {
            _exit(17);
        }
        char second_ns[64]{};
        if (!readlink_text("/proc/self/ns/pid", second_ns, sizeof(second_ns))) {
            _exit(18);
        }
        _exit(strcmp(second_ns, root_ns) == 0 ? 0 : 19);
    }
    if (waitpid(second, &status, 0) != second) {
        close(root_fd);
        return 20;
    }
    close(root_fd);
    if (!WIFEXITED(status) || WEXITSTATUS(status) != 0) {
        return 21;
    }
    return 0;
}

int32_t mount_namespace_grandchild(const char* expected_link) {
    char link[64]{};
    if (!readlink_text("/proc/self/ns/mnt", link, sizeof(link))) {
        return 1;
    }
    return strcmp(link, expected_link) == 0 ? 0 : 2;
}

int32_t mount_namespace_child() {
    if (!directory_has_entry("/proc/self/ns", "mnt")) {
        return 1;
    }
    char root_ns[64]{};
    if (!readlink_text("/proc/self/ns/mnt", root_ns, sizeof(root_ns))) {
        return 2;
    }
    if (!valid_mnt_ns_link(root_ns)) {
        return 3;
    }
    const auto root_fd = open("/proc/self/ns/mnt", O_RDONLY);
    if (root_fd < 0) {
        return 4;
    }
    const auto regular_fd = open(MINIOS_LAB_FS_USERNS_OWNED_PATH, O_RDONLY);
    if (regular_fd < 0) {
        close(root_fd);
        return 5;
    }
    if (syscall(SYS_setns, regular_fd, MINIOS_LAB_FS_USERNS_NEWNS_FLAG) != -1 || errno != EINVAL) {
        close(root_fd);
        close(regular_fd);
        return 6;
    }
    if (syscall(SYS_setns, root_fd, MINIOS_LAB_FS_USERNS_NEWUSER_FLAG) != -1 || errno != EINVAL) {
        close(root_fd);
        close(regular_fd);
        return 7;
    }
    if (syscall(SYS_setns, root_fd, MINIOS_LAB_FS_USERNS_NEWNS_FLAG) != 0) {
        close(root_fd);
        close(regular_fd);
        return 8;
    }
    if (syscall(SYS_unshare, MINIOS_LAB_FS_USERNS_NEWNS_FLAG) != 0) {
        close(root_fd);
        close(regular_fd);
        return 9;
    }
    char unshared_ns[64]{};
    if (!readlink_text("/proc/self/ns/mnt", unshared_ns, sizeof(unshared_ns))) {
        close(root_fd);
        close(regular_fd);
        return 10;
    }
    if (!valid_mnt_ns_link(unshared_ns)) {
        close(root_fd);
        close(regular_fd);
        return 11;
    }
    if (strcmp(unshared_ns, root_ns) == 0) {
        close(root_fd);
        close(regular_fd);
        return 12;
    }
    const auto unshared_fd = open("/proc/self/ns/mnt", O_RDONLY);
    if (unshared_fd < 0) {
        close(root_fd);
        close(regular_fd);
        return 13;
    }
    const auto grandchild = fork();
    if (grandchild < 0) {
        close(root_fd);
        close(regular_fd);
        close(unshared_fd);
        return 14;
    }
    if (!grandchild) {
        _exit(mount_namespace_grandchild(unshared_ns));
    }
    int32_t status = 0;
    if (waitpid(grandchild, &status, 0) != grandchild) {
        close(root_fd);
        close(regular_fd);
        close(unshared_fd);
        return 15;
    }
    if (!WIFEXITED(status) || WEXITSTATUS(status) != 0) {
        close(root_fd);
        close(regular_fd);
        close(unshared_fd);
        return 16;
    }
    if (syscall(SYS_setns, root_fd, MINIOS_LAB_FS_USERNS_NEWNS_FLAG) != 0) {
        close(root_fd);
        close(regular_fd);
        close(unshared_fd);
        return 17;
    }
    char restored_ns[64]{};
    if (!readlink_text("/proc/self/ns/mnt", restored_ns, sizeof(restored_ns))) {
        close(root_fd);
        close(regular_fd);
        close(unshared_fd);
        return 18;
    }
    if (strcmp(restored_ns, root_ns) != 0) {
        close(root_fd);
        close(regular_fd);
        close(unshared_fd);
        return 19;
    }
    if (syscall(SYS_setns, unshared_fd, MINIOS_LAB_FS_USERNS_NEWNS_FLAG) != 0) {
        close(root_fd);
        close(regular_fd);
        close(unshared_fd);
        return 20;
    }
    char reentered_ns[64]{};
    if (!readlink_text("/proc/self/ns/mnt", reentered_ns, sizeof(reentered_ns))) {
        close(root_fd);
        close(regular_fd);
        close(unshared_fd);
        return 21;
    }
    if (strcmp(reentered_ns, unshared_ns) != 0) {
        close(root_fd);
        close(regular_fd);
        close(unshared_fd);
        return 22;
    }
    if (syscall(SYS_setns, root_fd, MINIOS_LAB_FS_USERNS_NEWNS_FLAG) != 0) {
        close(root_fd);
        close(regular_fd);
        close(unshared_fd);
        return 23;
    }
    if (!readlink_text("/proc/self/ns/mnt", restored_ns, sizeof(restored_ns))) {
        close(root_fd);
        close(regular_fd);
        close(unshared_fd);
        return 24;
    }
    if (strcmp(restored_ns, root_ns) != 0) {
        close(root_fd);
        close(regular_fd);
        close(unshared_fd);
        return 25;
    }
    close(root_fd);
    close(regular_fd);
    close(unshared_fd);
    return 0;
}

bool mount_file_matches() {
    char text[64]{};
    size_t length = 0;
    if (!read_status_text(MINIOS_LAB_FS_MOUNT_FILE, text, sizeof(text), length)) {
        return false;
    }
    const auto expected = strlen(MINIOS_LAB_FS_MOUNT_TEXT);
    return length == expected && memcmp(text, MINIOS_LAB_FS_MOUNT_TEXT, expected) == 0;
}

int32_t mount_bind_check() {
    (void)mkdir(MINIOS_LAB_FS_BIND_TARGET, 0755);
    (void)mkdir(MINIOS_LAB_FS_BIND_SOURCE, 0755);
    const auto source_file = open(MINIOS_LAB_FS_BIND_SOURCE_FILE, O_CREAT | O_RDWR | O_TRUNC, 0600);
    if (source_file < 0) {
        return 1;
    }
    if (!write_text(source_file, MINIOS_LAB_FS_MOUNT_TEXT)) {
        close(source_file);
        return 2;
    }
    close(source_file);
    if (syscall(SYS_mount, MINIOS_LAB_FS_BIND_SOURCE, MINIOS_LAB_FS_BIND_TARGET, nullptr, MS_BIND, nullptr) != 0) {
        return 3;
    }
    const auto read_bound = open(MINIOS_LAB_FS_BIND_TARGET_FILE, O_RDONLY);
    if (read_bound < 0) {
        return 4;
    }
    const auto content_ok = read_text(read_bound, MINIOS_LAB_FS_MOUNT_TEXT);
    close(read_bound);
    if (!content_ok) {
        return 5;
    }
    const auto target_new = open(MINIOS_LAB_FS_BIND_TARGET_NEW, O_CREAT | O_RDWR | O_TRUNC, 0600);
    if (target_new < 0) {
        return 6;
    }
    if (!write_text(target_new, MINIOS_LAB_FS_MOUNT_DETACH_CHANGED)) {
        close(target_new);
        return 7;
    }
    close(target_new);
    const auto source_visible = open("/tmp/abi/fs-mount-point/bind-src/new-value", O_RDONLY);
    if (source_visible < 0) {
        return 8;
    }
    const auto source_content_ok = read_text(source_visible, MINIOS_LAB_FS_MOUNT_DETACH_CHANGED);
    close(source_visible);
    if (!source_content_ok) {
        return 9;
    }
    struct stat bind_parent{};
    struct stat abi_parent{};
    if (stat("/tmp/abi/fs-bind-target/..", &bind_parent) != 0) {
        return 12;
    }
    if (stat("/tmp/abi", &abi_parent) != 0) {
        return 12;
    }
    if (bind_parent.st_ino != abi_parent.st_ino || bind_parent.st_dev != abi_parent.st_dev) {
        return 13;
    }
    if (syscall(SYS_umount2, MINIOS_LAB_FS_BIND_TARGET, 0) != 0) {
        return 10;
    }
    const auto gone = open(MINIOS_LAB_FS_BIND_TARGET_FILE, O_RDONLY);
    if (gone != -1 || errno != ENOENT) {
        return 11;
    }
    unlink(MINIOS_LAB_FS_BIND_TARGET_NEW);
    unlink(MINIOS_LAB_FS_BIND_SOURCE_FILE);
    rmdir(MINIOS_LAB_FS_BIND_SOURCE);
    rmdir(MINIOS_LAB_FS_BIND_TARGET);

    const auto file_source = open(MINIOS_LAB_FS_BIND_FILE_SOURCE, O_CREAT | O_RDWR | O_TRUNC, 0600);
    if (file_source < 0) {
        return 14;
    }
    if (!write_text(file_source, MINIOS_LAB_FS_MOUNT_TEXT)) {
        close(file_source);
        return 15;
    }
    close(file_source);
    const auto file_target = open(MINIOS_LAB_FS_BIND_FILE_TARGET, O_CREAT | O_RDWR | O_TRUNC, 0600);
    if (file_target < 0) {
        return 16;
    }
    if (!write_text(file_target, MINIOS_LAB_FS_MOUNT_DETACH_CHANGED)) {
        close(file_target);
        return 17;
    }
    close(file_target);
    if (syscall(SYS_mount, MINIOS_LAB_FS_BIND_FILE_SOURCE, MINIOS_LAB_FS_BIND_FILE_TARGET, nullptr, MS_BIND, nullptr) !=
        0) {
        return 18;
    }
    const auto bound_file = open(MINIOS_LAB_FS_BIND_FILE_TARGET, O_RDONLY);
    if (bound_file < 0) {
        return 19;
    }
    const auto bound_file_ok = read_text(bound_file, MINIOS_LAB_FS_MOUNT_TEXT);
    close(bound_file);
    if (!bound_file_ok) {
        return 20;
    }
    const auto bound_write = open(MINIOS_LAB_FS_BIND_FILE_TARGET, O_WRONLY | O_TRUNC);
    if (bound_write < 0) {
        return 21;
    }
    if (!write_text(bound_write, MINIOS_LAB_FS_BIND_FILE_WRITTEN)) {
        close(bound_write);
        return 22;
    }
    close(bound_write);
    const auto file_source_check = open(MINIOS_LAB_FS_BIND_FILE_SOURCE, O_RDONLY);
    if (file_source_check < 0) {
        return 23;
    }
    const auto file_source_ok = read_text(file_source_check, MINIOS_LAB_FS_BIND_FILE_WRITTEN);
    close(file_source_check);
    if (!file_source_ok) {
        return 24;
    }
    if (syscall(SYS_umount2, MINIOS_LAB_FS_BIND_FILE_TARGET, 0) != 0) {
        return 25;
    }
    const auto file_target_restored = open(MINIOS_LAB_FS_BIND_FILE_TARGET, O_RDONLY);
    if (file_target_restored < 0) {
        return 26;
    }
    const auto file_target_ok = read_text(file_target_restored, MINIOS_LAB_FS_MOUNT_DETACH_CHANGED);
    close(file_target_restored);
    if (!file_target_ok) {
        return 27;
    }
    unlink(MINIOS_LAB_FS_BIND_FILE_SOURCE);
    unlink(MINIOS_LAB_FS_BIND_FILE_TARGET);
    return 0;
}

int32_t mount_recursive_bind_check() {
    (void)mkdir(MINIOS_LAB_FS_BIND_TREE, 0755);
    (void)mkdir(MINIOS_LAB_FS_BIND_TREE_SOURCE, 0755);
    (void)mkdir(MINIOS_LAB_FS_BIND_TREE_NESTED, 0755);
    (void)mkdir(MINIOS_LAB_FS_BIND_TREE_NONREC, 0755);
    (void)mkdir(MINIOS_LAB_FS_BIND_TREE_REC, 0755);
    if (syscall(SYS_mount, "none", MINIOS_LAB_FS_BIND_TREE_NESTED, "tmpfs", 0, "") != 0) {
        return 1;
    }
    const auto value = open(MINIOS_LAB_FS_BIND_TREE_VALUE, O_CREAT | O_RDWR | O_TRUNC, 0600);
    if (value < 0) {
        return 2;
    }
    if (!write_text(value, MINIOS_LAB_FS_MOUNT_TEXT)) {
        close(value);
        return 3;
    }
    close(value);
    if (syscall(SYS_mount, MINIOS_LAB_FS_BIND_TREE_SOURCE, MINIOS_LAB_FS_BIND_TREE_NONREC, nullptr, MS_BIND, nullptr) !=
        0) {
        return 4;
    }
    struct stat nonrec_nested{};
    if (stat(MINIOS_LAB_FS_BIND_TREE_NONREC_NESTED, &nonrec_nested) != 0) {
        return 5;
    }
    if (!S_ISDIR(nonrec_nested.st_mode)) {
        return 5;
    }
    if (open(MINIOS_LAB_FS_BIND_TREE_NONREC_VALUE, O_RDONLY) != -1 || errno != ENOENT) {
        return 6;
    }
    if (syscall(SYS_umount2, MINIOS_LAB_FS_BIND_TREE_NONREC, 0) != 0) {
        return 7;
    }
    if (syscall(SYS_mount, MINIOS_LAB_FS_BIND_TREE_SOURCE, MINIOS_LAB_FS_BIND_TREE_REC, nullptr, MS_BIND | MS_REC,
                nullptr) != 0) {
        return 8;
    }
    const auto rec_value = open(MINIOS_LAB_FS_BIND_TREE_REC_VALUE, O_RDONLY);
    if (rec_value < 0) {
        return 9;
    }
    const auto rec_value_ok = read_text(rec_value, MINIOS_LAB_FS_MOUNT_TEXT);
    close(rec_value);
    if (!rec_value_ok) {
        return 10;
    }
    const auto rec_top = open(MINIOS_LAB_FS_BIND_TREE_REC_TOP, O_CREAT | O_RDWR | O_TRUNC, 0600);
    if (rec_top < 0) {
        return 11;
    }
    if (!write_text(rec_top, MINIOS_LAB_FS_MOUNT_DETACH_CHANGED)) {
        close(rec_top);
        return 12;
    }
    close(rec_top);
    const auto source_top = open(MINIOS_LAB_FS_BIND_TREE_SOURCE_TOP, O_RDONLY);
    if (source_top < 0) {
        return 13;
    }
    const auto source_top_ok = read_text(source_top, MINIOS_LAB_FS_MOUNT_DETACH_CHANGED);
    close(source_top);
    if (!source_top_ok) {
        return 14;
    }
    const auto nested_new = open(MINIOS_LAB_FS_BIND_TREE_REC_NESTED_NEW, O_CREAT | O_RDWR | O_TRUNC, 0600);
    if (nested_new < 0) {
        return 15;
    }
    if (!write_text(nested_new, MINIOS_LAB_FS_BIND_FILE_WRITTEN)) {
        close(nested_new);
        return 16;
    }
    close(nested_new);
    const auto source_nested_new = open(MINIOS_LAB_FS_BIND_TREE_NESTED_NEW, O_RDONLY);
    if (source_nested_new < 0) {
        return 17;
    }
    const auto source_nested_ok = read_text(source_nested_new, MINIOS_LAB_FS_BIND_FILE_WRITTEN);
    close(source_nested_new);
    if (!source_nested_ok) {
        return 18;
    }
    if (syscall(SYS_umount2, MINIOS_LAB_FS_BIND_TREE_REC_NESTED, 0) != 0) {
        return 19;
    }
    if (open(MINIOS_LAB_FS_BIND_TREE_REC_VALUE, O_RDONLY) != -1 || errno != ENOENT) {
        return 20;
    }
    const auto source_still = open(MINIOS_LAB_FS_BIND_TREE_VALUE, O_RDONLY);
    if (source_still < 0) {
        return 21;
    }
    const auto source_still_ok = read_text(source_still, MINIOS_LAB_FS_MOUNT_TEXT);
    close(source_still);
    if (!source_still_ok) {
        return 22;
    }
    if (syscall(SYS_umount2, MINIOS_LAB_FS_BIND_TREE_REC, 0) != 0) {
        return 23;
    }
    if (open(MINIOS_LAB_FS_BIND_TREE_REC_TOP, O_RDONLY) != -1 || errno != ENOENT) {
        return 24;
    }
    if (syscall(SYS_umount2, MINIOS_LAB_FS_BIND_TREE_NESTED, 0) != 0) {
        return 25;
    }
    unlink(MINIOS_LAB_FS_BIND_TREE_SOURCE_TOP);
    rmdir(MINIOS_LAB_FS_BIND_TREE_NESTED);
    rmdir(MINIOS_LAB_FS_BIND_TREE_SOURCE);
    rmdir(MINIOS_LAB_FS_BIND_TREE_NONREC);
    rmdir(MINIOS_LAB_FS_BIND_TREE_REC);
    rmdir(MINIOS_LAB_FS_BIND_TREE);
    return 0;
}

int32_t mount_move_check() {
    (void)mkdir(MINIOS_LAB_FS_MOVE_SOURCE, 0755);
    (void)mkdir(MINIOS_LAB_FS_MOVE_PARENT, 0755);
    (void)mkdir(MINIOS_LAB_FS_MOVE_TARGET, 0755);
    if (syscall(SYS_mount, "none", MINIOS_LAB_FS_MOVE_SOURCE, "tmpfs", 0, "") != 0) {
        return 1;
    }
    if (mkdir(MINIOS_LAB_FS_MOVE_SOURCE_CHILD, 0755) != 0) {
        return 2;
    }
    if (syscall(SYS_mount, "none", MINIOS_LAB_FS_MOVE_SOURCE_CHILD, "tmpfs", 0, "") != 0) {
        return 3;
    }
    const auto child_value = open(MINIOS_LAB_FS_MOVE_SOURCE_CHILD_VALUE, O_CREAT | O_RDWR | O_TRUNC, 0600);
    if (child_value < 0) {
        return 4;
    }
    if (!write_text(child_value, MINIOS_LAB_FS_MOUNT_TEXT)) {
        close(child_value);
        return 5;
    }
    close(child_value);
    const auto top_value = open(MINIOS_LAB_FS_MOVE_SOURCE_TOP, O_CREAT | O_RDWR | O_TRUNC, 0600);
    if (top_value < 0) {
        return 6;
    }
    if (!write_text(top_value, MINIOS_LAB_FS_MOUNT_DETACH_CHANGED)) {
        close(top_value);
        return 7;
    }
    close(top_value);
    if (syscall(SYS_mount, MINIOS_LAB_FS_MOVE_SOURCE, MINIOS_LAB_FS_MOVE_TARGET, nullptr, MS_MOVE, nullptr) != 0) {
        return 8;
    }
    if (open(MINIOS_LAB_FS_MOVE_SOURCE_TOP, O_RDONLY) != -1 || errno != ENOENT) {
        return 9;
    }
    const auto moved_top = open(MINIOS_LAB_FS_MOVE_TARGET_TOP, O_RDONLY);
    if (moved_top < 0) {
        return 10;
    }
    const auto moved_top_ok = read_text(moved_top, MINIOS_LAB_FS_MOUNT_DETACH_CHANGED);
    close(moved_top);
    if (!moved_top_ok) {
        return 11;
    }
    const auto moved_child = open(MINIOS_LAB_FS_MOVE_TARGET_CHILD_VALUE, O_RDONLY);
    if (moved_child < 0) {
        return 12;
    }
    const auto moved_child_ok = read_text(moved_child, MINIOS_LAB_FS_MOUNT_TEXT);
    close(moved_child);
    if (!moved_child_ok) {
        return 13;
    }
    struct stat moved_parent{};
    struct stat expected_parent{};
    if (stat("/tmp/abi/fs-move-parent/target/..", &moved_parent) != 0) {
        return 14;
    }
    if (stat(MINIOS_LAB_FS_MOVE_PARENT, &expected_parent) != 0) {
        return 14;
    }
    if (moved_parent.st_ino != expected_parent.st_ino || moved_parent.st_dev != expected_parent.st_dev) {
        return 15;
    }
    if (syscall(SYS_umount2, MINIOS_LAB_FS_MOVE_SOURCE, 0) != -1 || errno != EINVAL) {
        return 16;
    }
    if (syscall(SYS_umount2, MINIOS_LAB_FS_MOVE_TARGET_CHILD, 0) != 0) {
        return 17;
    }
    if (open(MINIOS_LAB_FS_MOVE_TARGET_CHILD_VALUE, O_RDONLY) != -1 || errno != ENOENT) {
        return 18;
    }
    if (syscall(SYS_umount2, MINIOS_LAB_FS_MOVE_TARGET, 0) != 0) {
        return 19;
    }
    if (open(MINIOS_LAB_FS_MOVE_TARGET_TOP, O_RDONLY) != -1 || errno != ENOENT) {
        return 20;
    }
    rmdir(MINIOS_LAB_FS_MOVE_TARGET);
    rmdir(MINIOS_LAB_FS_MOVE_PARENT);
    rmdir(MINIOS_LAB_FS_MOVE_SOURCE);
    return 0;
}

int32_t mount_unbindable_check() {
    (void)mkdir(MINIOS_LAB_FS_UNBIND_POINT, 0755);
    (void)mkdir(MINIOS_LAB_FS_UNBIND_TARGET, 0755);
    if (syscall(SYS_mount, "none", MINIOS_LAB_FS_UNBIND_POINT, "tmpfs", 0, "") != 0) {
        return 1;
    }
    if (mkdir(MINIOS_LAB_FS_UNBIND_SUB, 0755) != 0) {
        return 2;
    }
    if (syscall(SYS_mount, nullptr, MINIOS_LAB_FS_UNBIND_POINT, nullptr, MS_UNBINDABLE, nullptr) != 0) {
        return 3;
    }
    if (syscall(SYS_mount, MINIOS_LAB_FS_UNBIND_SUB, MINIOS_LAB_FS_UNBIND_TARGET, nullptr, MS_BIND, nullptr) != -1 ||
        errno != EINVAL) {
        return 4;
    }
    if (syscall(SYS_mount, nullptr, MINIOS_LAB_FS_UNBIND_POINT, nullptr, MS_PRIVATE, nullptr) != 0) {
        return 5;
    }
    if (syscall(SYS_mount, MINIOS_LAB_FS_UNBIND_SUB, MINIOS_LAB_FS_UNBIND_TARGET, nullptr, MS_BIND, nullptr) != 0) {
        return 6;
    }
    if (syscall(SYS_umount2, MINIOS_LAB_FS_UNBIND_TARGET, 0) != 0) {
        return 7;
    }
    if (syscall(SYS_umount2, MINIOS_LAB_FS_UNBIND_POINT, 0) != 0) {
        return 8;
    }
    rmdir(MINIOS_LAB_FS_UNBIND_POINT);
    rmdir(MINIOS_LAB_FS_UNBIND_TARGET);
    return 0;
}

int32_t mount_propagation_private_child(int ready_fd, int go_fd) {
    if (syscall(SYS_unshare, MINIOS_LAB_FS_USERNS_NEWNS_FLAG) != 0) {
        return 1;
    }
    if (syscall(SYS_mount, nullptr, MINIOS_LAB_FS_PROP_PRIVATE_POINT, nullptr, MS_PRIVATE, nullptr) != 0) {
        return 2;
    }
    if (syscall(SYS_mount, "none", MINIOS_LAB_FS_PROP_PRIVATE_CHILD, "tmpfs", 0, "") != 0) {
        return 3;
    }
    const auto marker = open(MINIOS_LAB_FS_PROP_PRIVATE_MARKER, O_CREAT | O_RDWR | O_TRUNC, 0600);
    if (marker < 0) {
        return 4;
    }
    const auto written = write_text(marker, MINIOS_LAB_FS_PROP_TEXT);
    close(marker);
    if (!written) {
        return 5;
    }
    if (!pipe_write_byte(ready_fd)) {
        return 6;
    }
    if (!pipe_read_byte(go_fd)) {
        return 7;
    }
    if (syscall(SYS_umount2, MINIOS_LAB_FS_PROP_PRIVATE_CHILD, 0) != 0) {
        return 8;
    }
    return 0;
}

int32_t mount_propagation_private_check() {
    (void)mkdir(MINIOS_LAB_FS_PROP_PRIVATE_POINT, 0755);
    if (syscall(SYS_mount, "none", MINIOS_LAB_FS_PROP_PRIVATE_POINT, "tmpfs", 0, "") != 0) {
        return 1;
    }
    if (mkdir(MINIOS_LAB_FS_PROP_PRIVATE_CHILD, 0755) != 0) {
        return 2;
    }
    if (syscall(SYS_mount, nullptr, MINIOS_LAB_FS_PROP_PRIVATE_POINT, nullptr, MS_SHARED, nullptr) != 0) {
        return 3;
    }
    int ready[2]{};
    int go[2]{};
    if (pipe(ready) != 0 || pipe(go) != 0) {
        return 4;
    }
    const auto child = fork();
    if (child < 0) {
        return 5;
    }
    if (!child) {
        close(ready[0]);
        close(go[1]);
        _exit(mount_propagation_private_child(ready[1], go[0]));
    }
    close(ready[1]);
    close(go[0]);
    if (!pipe_read_byte(ready[0])) {
        return 6;
    }
    if (open(MINIOS_LAB_FS_PROP_PRIVATE_MARKER, O_RDONLY) != -1 || errno != ENOENT) {
        return 7;
    }
    if (!pipe_write_byte(go[1])) {
        return 8;
    }
    int32_t status = 0;
    if (waitpid(child, &status, 0) != child) {
        return 9;
    }
    if (!WIFEXITED(status) || WEXITSTATUS(status) != 0) {
        return 10;
    }
    close(ready[0]);
    close(go[1]);
    if (syscall(SYS_umount2, MINIOS_LAB_FS_PROP_PRIVATE_POINT, 0) != 0) {
        return 11;
    }
    rmdir(MINIOS_LAB_FS_PROP_PRIVATE_CHILD);
    rmdir(MINIOS_LAB_FS_PROP_PRIVATE_POINT);
    return 0;
}

int32_t mount_propagation_slave_child(int ready_fd, int go_fd) {
    if (syscall(SYS_unshare, MINIOS_LAB_FS_USERNS_NEWNS_FLAG) != 0) {
        return 1;
    }
    if (syscall(SYS_mount, nullptr, MINIOS_LAB_FS_PROP_SLAVE_POINT, nullptr, MS_SLAVE, nullptr) != 0) {
        return 2;
    }
    if (syscall(SYS_mount, "none", MINIOS_LAB_FS_PROP_SLAVE_FROM_CHILD, "tmpfs", 0, "") != 0) {
        return 3;
    }
    const auto child_file = open(MINIOS_LAB_FS_PROP_SLAVE_FROM_CHILD_FILE, O_CREAT | O_RDWR | O_TRUNC, 0600);
    if (child_file < 0) {
        return 4;
    }
    const auto child_written = write_text(child_file, MINIOS_LAB_FS_PROP_SLAVE_CHILD_TEXT);
    close(child_file);
    if (!child_written) {
        return 5;
    }
    if (!pipe_write_byte(ready_fd)) {
        return 6;
    }
    if (!pipe_read_byte(go_fd)) {
        return 7;
    }
    const auto parent_file = open(MINIOS_LAB_FS_PROP_SLAVE_FROM_PARENT_FILE, O_RDONLY);
    if (parent_file < 0) {
        return 8;
    }
    const auto parent_ok = read_text(parent_file, MINIOS_LAB_FS_PROP_SLAVE_PARENT_TEXT);
    close(parent_file);
    if (!parent_ok) {
        return 9;
    }
    if (syscall(SYS_umount2, MINIOS_LAB_FS_PROP_SLAVE_FROM_PARENT, 0) != 0) {
        return 10;
    }
    if (syscall(SYS_umount2, MINIOS_LAB_FS_PROP_SLAVE_FROM_CHILD, 0) != 0) {
        return 11;
    }
    return 0;
}

int32_t mount_propagation_slave_check() {
    (void)mkdir(MINIOS_LAB_FS_PROP_SLAVE_POINT, 0755);
    if (syscall(SYS_mount, "none", MINIOS_LAB_FS_PROP_SLAVE_POINT, "tmpfs", 0, "") != 0) {
        return 1;
    }
    if (mkdir(MINIOS_LAB_FS_PROP_SLAVE_FROM_PARENT, 0755) != 0) {
        return 2;
    }
    if (mkdir(MINIOS_LAB_FS_PROP_SLAVE_FROM_CHILD, 0755) != 0) {
        return 3;
    }
    if (syscall(SYS_mount, nullptr, MINIOS_LAB_FS_PROP_SLAVE_POINT, nullptr, MS_SHARED, nullptr) != 0) {
        return 4;
    }
    int ready[2]{};
    int go[2]{};
    if (pipe(ready) != 0 || pipe(go) != 0) {
        return 5;
    }
    const auto child = fork();
    if (child < 0) {
        return 6;
    }
    if (!child) {
        close(ready[0]);
        close(go[1]);
        _exit(mount_propagation_slave_child(ready[1], go[0]));
    }
    close(ready[1]);
    close(go[0]);
    if (!pipe_read_byte(ready[0])) {
        return 7;
    }
    if (open(MINIOS_LAB_FS_PROP_SLAVE_FROM_CHILD_FILE, O_RDONLY) != -1 || errno != ENOENT) {
        return 8;
    }
    if (syscall(SYS_mount, "none", MINIOS_LAB_FS_PROP_SLAVE_FROM_PARENT, "tmpfs", 0, "") != 0) {
        return 9;
    }
    const auto parent_file = open(MINIOS_LAB_FS_PROP_SLAVE_FROM_PARENT_FILE, O_CREAT | O_RDWR | O_TRUNC, 0600);
    if (parent_file < 0) {
        return 10;
    }
    const auto parent_written = write_text(parent_file, MINIOS_LAB_FS_PROP_SLAVE_PARENT_TEXT);
    close(parent_file);
    if (!parent_written) {
        return 11;
    }
    if (!pipe_write_byte(go[1])) {
        return 12;
    }
    int32_t status = 0;
    if (waitpid(child, &status, 0) != child) {
        return 13;
    }
    if (!WIFEXITED(status) || WEXITSTATUS(status) != 0) {
        return 14;
    }
    const auto parent_still = open(MINIOS_LAB_FS_PROP_SLAVE_FROM_PARENT_FILE, O_RDONLY);
    if (parent_still < 0) {
        return 15;
    }
    const auto parent_still_ok = read_text(parent_still, MINIOS_LAB_FS_PROP_SLAVE_PARENT_TEXT);
    close(parent_still);
    if (!parent_still_ok) {
        return 16;
    }
    close(ready[0]);
    close(go[1]);
    if (syscall(SYS_umount2, MINIOS_LAB_FS_PROP_SLAVE_FROM_PARENT, 0) != 0) {
        return 17;
    }
    if (open(MINIOS_LAB_FS_PROP_SLAVE_FROM_PARENT_FILE, O_RDONLY) != -1 || errno != ENOENT) {
        return 18;
    }
    if (syscall(SYS_umount2, MINIOS_LAB_FS_PROP_SLAVE_POINT, 0) != 0) {
        return 19;
    }
    rmdir(MINIOS_LAB_FS_PROP_SLAVE_FROM_PARENT);
    rmdir(MINIOS_LAB_FS_PROP_SLAVE_FROM_CHILD);
    rmdir(MINIOS_LAB_FS_PROP_SLAVE_POINT);
    return 0;
}

int32_t mount_propagation_child(int ready_fd, int go_fd) {
    if (syscall(SYS_unshare, MINIOS_LAB_FS_USERNS_NEWNS_FLAG) != 0) {
        return 1;
    }
    if (syscall(SYS_mount, "none", MINIOS_LAB_FS_PROP_CHILD, "tmpfs", 0, "") != 0) {
        return 2;
    }
    const auto marker = open(MINIOS_LAB_FS_PROP_MARKER, O_CREAT | O_RDWR | O_TRUNC, 0600);
    if (marker < 0) {
        return 3;
    }
    const auto written = write_text(marker, MINIOS_LAB_FS_PROP_TEXT);
    close(marker);
    if (!written) {
        return 4;
    }
    if (!pipe_write_byte(ready_fd)) {
        return 5;
    }
    if (!pipe_read_byte(go_fd)) {
        return 6;
    }
    if (syscall(SYS_umount2, MINIOS_LAB_FS_PROP_CHILD, 0) != 0) {
        return 7;
    }
    return 0;
}

int32_t mount_propagation_check() {
    (void)mkdir(MINIOS_LAB_FS_PROP_POINT, 0755);
    if (syscall(SYS_mount, "none", MINIOS_LAB_FS_PROP_POINT, "tmpfs", 0, "") != 0) {
        return 1;
    }
    if (mkdir(MINIOS_LAB_FS_PROP_CHILD, 0755) != 0) {
        return 2;
    }
    if (syscall(SYS_mount, nullptr, MINIOS_LAB_FS_PROP_POINT, nullptr, MS_SHARED, nullptr) != 0) {
        return 3;
    }
    int ready[2]{};
    int go[2]{};
    if (pipe(ready) != 0 || pipe(go) != 0) {
        return 4;
    }
    const auto child = fork();
    if (child < 0) {
        return 5;
    }
    if (!child) {
        close(ready[0]);
        close(go[1]);
        _exit(mount_propagation_child(ready[1], go[0]));
    }
    close(ready[1]);
    close(go[0]);
    if (!pipe_read_byte(ready[0])) {
        return 6;
    }
    char text[64]{};
    size_t text_length = 0;
    if (!read_status_text(MINIOS_LAB_FS_PROP_MARKER, text, sizeof(text), text_length)) {
        return 7;
    }
    if (strcmp(text, MINIOS_LAB_FS_PROP_TEXT) != 0) {
        return 8;
    }
    if (!pipe_write_byte(go[1])) {
        return 9;
    }
    int32_t status = 0;
    if (waitpid(child, &status, 0) != child) {
        return 10;
    }
    if (!WIFEXITED(status) || WEXITSTATUS(status) != 0) {
        return 11;
    }
    const auto gone = open(MINIOS_LAB_FS_PROP_MARKER, O_RDONLY);
    if (gone != -1 || errno != ENOENT) {
        return 12;
    }
    close(ready[0]);
    close(go[1]);
    if (syscall(SYS_umount2, MINIOS_LAB_FS_PROP_POINT, 0) != 0) {
        return 13;
    }
    rmdir(MINIOS_LAB_FS_PROP_CHILD);
    rmdir(MINIOS_LAB_FS_PROP_POINT);
    return 0;
}

constexpr int64_t MINIOS_LAB_FS_MOUNT_FUTURE_SECONDS = 2000000000LL;
constexpr int64_t MINIOS_LAB_FS_MOUNT_PAST_SECONDS = 1000000000LL;
constexpr int64_t MINIOS_LAB_FS_MOUNT_FUTURE_NANOSECONDS = 123456789LL;

bool mount_read_file_and_stat(const char* path, struct stat& info) {
    const auto fd = open(path, O_RDONLY);
    if (fd < 0) {
        return false;
    }
    char buffer[64]{};
    const auto count = read(fd, buffer, sizeof(buffer));
    close(fd);
    return count > 0 && stat(path, &info) == 0;
}

int32_t mount_flags_check() {
    if (syscall(SYS_mount, nullptr, MINIOS_LAB_FS_MOUNT_POINT, nullptr, MS_REMOUNT | MS_RDONLY, nullptr) != 0) {
        return 1;
    }
    if (open(MINIOS_LAB_FS_MOUNT_FILE, O_WRONLY) != -1 || errno != EROFS) {
        return 2;
    }
    if (open(MINIOS_LAB_FS_MOUNT_NEW_FILE, O_CREAT | O_WRONLY, 0600) != -1 || errno != EROFS) {
        return 3;
    }
    const auto created_dir = mkdir(MINIOS_LAB_FS_MOUNT_NEW_DIR, 0755);
    if (created_dir != -1 || errno != EROFS) {
        return 6;
    }
    const auto removed_file = unlink(MINIOS_LAB_FS_MOUNT_FILE);
    if (removed_file != -1 || errno != EROFS) {
        return 7;
    }
    if (chmod(MINIOS_LAB_FS_MOUNT_FILE, 0600) != -1 || errno != EROFS) {
        return 8;
    }
    if (truncate(MINIOS_LAB_FS_MOUNT_FILE, 0) != -1 || errno != EROFS) {
        return 9;
    }
    const auto readonly_fd = open(MINIOS_LAB_FS_MOUNT_FILE, O_RDONLY);
    if (readonly_fd < 0) {
        return 10;
    }
    if (!read_text(readonly_fd, MINIOS_LAB_FS_MOUNT_TEXT)) {
        close(readonly_fd);
        return 11;
    }
    close(readonly_fd);
    if (syscall(SYS_mount, nullptr, MINIOS_LAB_FS_MOUNT_POINT, nullptr, MS_REMOUNT, nullptr) != 0) {
        return 12;
    }
    const auto writable_fd = open(MINIOS_LAB_FS_MOUNT_NEW_FILE, O_CREAT | O_RDWR, 0600);
    if (writable_fd < 0) {
        return 13;
    }
    close(writable_fd);
    if (unlink(MINIOS_LAB_FS_MOUNT_NEW_FILE) != 0) {
        return 14;
    }
    if (symlink("mounted", MINIOS_LAB_FS_MOUNT_LINK) != 0) {
        return 15;
    }
    if (syscall(SYS_mount, nullptr, MINIOS_LAB_FS_MOUNT_POINT, nullptr, MS_REMOUNT | MS_NOSYMFOLLOW, nullptr) != 0) {
        return 16;
    }
    if (open(MINIOS_LAB_FS_MOUNT_LINK, O_RDONLY) != -1 || errno != ELOOP) {
        return 17;
    }
    char target[16]{};
    const auto target_length = readlink(MINIOS_LAB_FS_MOUNT_LINK, target, sizeof(target));
    if (target_length != 7 || memcmp(target, "mounted", 7) != 0) {
        return 18;
    }
    if (syscall(SYS_mount, nullptr, MINIOS_LAB_FS_MOUNT_POINT, nullptr, MS_REMOUNT, nullptr) != 0) {
        return 19;
    }
    const auto link_fd = open(MINIOS_LAB_FS_MOUNT_LINK, O_RDONLY);
    if (link_fd < 0) {
        return 20;
    }
    if (!read_text(link_fd, MINIOS_LAB_FS_MOUNT_TEXT)) {
        close(link_fd);
        return 21;
    }
    close(link_fd);
    if (unlink(MINIOS_LAB_FS_MOUNT_LINK) != 0) {
        return 22;
    }
    const auto noexec_fd = open(MINIOS_LAB_FS_MOUNT_NOEXEC, O_CREAT | O_RDWR | O_TRUNC, 0755);
    if (noexec_fd < 0) {
        return 23;
    }
    if (!write_text(noexec_fd, "not-an-elf")) {
        close(noexec_fd);
        return 24;
    }
    close(noexec_fd);
    if (chmod(MINIOS_LAB_FS_MOUNT_NOEXEC, 0755) != 0) {
        return 25;
    }
    if (syscall(SYS_mount, nullptr, MINIOS_LAB_FS_MOUNT_POINT, nullptr, MS_REMOUNT | MS_NOEXEC, nullptr) != 0) {
        return 26;
    }
    const auto noexec_child = fork();
    if (noexec_child < 0) {
        return 27;
    }
    if (!noexec_child) {
        char* const argv[] = {const_cast<char*>(MINIOS_LAB_FS_MOUNT_NOEXEC), nullptr};
        char* const envp[] = {const_cast<char*>("PATH=/"), nullptr};
        execve(MINIOS_LAB_FS_MOUNT_NOEXEC, argv, envp);
        _exit(errno == EACCES ? 0 : 1);
    }
    int32_t noexec_status = 0;
    if (waitpid(noexec_child, &noexec_status, 0) != noexec_child) {
        return 28;
    }
    if (!WIFEXITED(noexec_status) || WEXITSTATUS(noexec_status) != 0) {
        return 29;
    }
    if (syscall(SYS_mount, nullptr, MINIOS_LAB_FS_MOUNT_POINT, nullptr, MS_REMOUNT, nullptr) != 0) {
        return 30;
    }
    if (unlink(MINIOS_LAB_FS_MOUNT_NOEXEC) != 0) {
        return 31;
    }
    const timespec future_times[2] = {{MINIOS_LAB_FS_MOUNT_FUTURE_SECONDS, MINIOS_LAB_FS_MOUNT_FUTURE_NANOSECONDS},
                                      {MINIOS_LAB_FS_MOUNT_PAST_SECONDS, 0}};
    struct stat time_info{};
    if (utimensat(AT_FDCWD, MINIOS_LAB_FS_MOUNT_FILE, future_times, 0) != 0) {
        return 32;
    }
    if (!mount_read_file_and_stat(MINIOS_LAB_FS_MOUNT_FILE, time_info)) {
        return 33;
    }
    if (time_info.st_atim.tv_sec != MINIOS_LAB_FS_MOUNT_FUTURE_SECONDS ||
        time_info.st_atim.tv_nsec != MINIOS_LAB_FS_MOUNT_FUTURE_NANOSECONDS) {
        return 34;
    }
    if (syscall(SYS_mount, nullptr, MINIOS_LAB_FS_MOUNT_POINT, nullptr, MS_REMOUNT | MS_NOATIME, nullptr) != 0) {
        return 35;
    }
    if (utimensat(AT_FDCWD, MINIOS_LAB_FS_MOUNT_FILE, future_times, 0) != 0) {
        return 36;
    }
    if (!mount_read_file_and_stat(MINIOS_LAB_FS_MOUNT_FILE, time_info)) {
        return 37;
    }
    if (time_info.st_atim.tv_sec != MINIOS_LAB_FS_MOUNT_FUTURE_SECONDS) {
        return 38;
    }
    if (syscall(SYS_mount, nullptr, MINIOS_LAB_FS_MOUNT_POINT, nullptr, MS_REMOUNT | MS_STRICTATIME, nullptr) != 0) {
        return 39;
    }
    if (utimensat(AT_FDCWD, MINIOS_LAB_FS_MOUNT_FILE, future_times, 0) != 0) {
        return 40;
    }
    if (!mount_read_file_and_stat(MINIOS_LAB_FS_MOUNT_FILE, time_info)) {
        return 41;
    }
    if (time_info.st_atim.tv_sec == MINIOS_LAB_FS_MOUNT_FUTURE_SECONDS) {
        return 42;
    }
    if (syscall(SYS_mount, nullptr, MINIOS_LAB_FS_MOUNT_POINT, nullptr, MS_REMOUNT | MS_RELATIME, nullptr) != 0) {
        return 43;
    }
    if (utimensat(AT_FDCWD, MINIOS_LAB_FS_MOUNT_FILE, future_times, 0) != 0) {
        return 44;
    }
    if (!mount_read_file_and_stat(MINIOS_LAB_FS_MOUNT_FILE, time_info)) {
        return 45;
    }
    if (time_info.st_atim.tv_sec != MINIOS_LAB_FS_MOUNT_FUTURE_SECONDS) {
        return 46;
    }
    if (syscall(SYS_mount, nullptr, MINIOS_LAB_FS_MOUNT_POINT, nullptr, MS_REMOUNT, nullptr) != 0) {
        return 56;
    }
    return 0;
}

int32_t mount_detach_check() {
    if (syscall(SYS_mount, "none", MINIOS_LAB_FS_MOUNT_POINT, "tmpfs", 0, "") != 0) {
        return 1;
    }
    const auto created = open(MINIOS_LAB_FS_MOUNT_FILE, O_CREAT | O_RDWR | O_TRUNC, 0600);
    if (created < 0) {
        return 2;
    }
    if (!write_text(created, MINIOS_LAB_FS_MOUNT_DETACH_TEXT)) {
        close(created);
        return 3;
    }
    close(created);
    const auto held = open(MINIOS_LAB_FS_MOUNT_FILE, O_RDWR);
    if (held < 0) {
        return 4;
    }
    if (syscall(SYS_umount2, MINIOS_LAB_FS_MOUNT_POINT, 0) != -1 || errno != EBUSY) {
        close(held);
        return 5;
    }
    if (syscall(SYS_umount2, MINIOS_LAB_FS_MOUNT_POINT, MNT_DETACH) != 0) {
        close(held);
        return 6;
    }
    if (open(MINIOS_LAB_FS_MOUNT_FILE, O_RDONLY) != -1 || errno != ENOENT) {
        close(held);
        return 7;
    }
    if (lseek(held, 0, SEEK_SET) != 0) {
        close(held);
        return 8;
    }
    char buffer[32]{};
    const auto expected = strlen(MINIOS_LAB_FS_MOUNT_DETACH_TEXT);
    const auto count = read(held, buffer, sizeof(buffer) - 1);
    if (count != static_cast<ssize_t>(expected)) {
        close(held);
        return 9;
    }
    if (memcmp(buffer, MINIOS_LAB_FS_MOUNT_DETACH_TEXT, expected) != 0) {
        close(held);
        return 10;
    }
    if (lseek(held, 0, SEEK_SET) != 0) {
        close(held);
        return 11;
    }
    if (!write_text(held, MINIOS_LAB_FS_MOUNT_DETACH_CHANGED)) {
        close(held);
        return 12;
    }
    if (lseek(held, 0, SEEK_SET) != 0) {
        close(held);
        return 13;
    }
    memset(buffer, 0, sizeof(buffer));
    const auto changed = strlen(MINIOS_LAB_FS_MOUNT_DETACH_CHANGED);
    const auto changed_count = read(held, buffer, changed);
    if (changed_count != static_cast<ssize_t>(changed)) {
        close(held);
        return 14;
    }
    if (memcmp(buffer, MINIOS_LAB_FS_MOUNT_DETACH_CHANGED, changed) != 0) {
        close(held);
        return 15;
    }
    close(held);
    if (syscall(SYS_mount, "none", MINIOS_LAB_FS_MOUNT_POINT, "tmpfs", 0, "") != 0) {
        return 16;
    }
    if (open(MINIOS_LAB_FS_MOUNT_FILE, O_RDONLY) != -1 || errno != ENOENT) {
        return 17;
    }
    if (syscall(SYS_umount2, MINIOS_LAB_FS_MOUNT_POINT, 0) != 0) {
        return 18;
    }
    unlink(MINIOS_LAB_FS_MOUNT_SYMLINK);
    if (symlink("fs-mount-point", MINIOS_LAB_FS_MOUNT_SYMLINK) != 0) {
        return 19;
    }
    if (syscall(SYS_mount, "none", MINIOS_LAB_FS_MOUNT_POINT, "tmpfs", 0, "") != 0) {
        unlink(MINIOS_LAB_FS_MOUNT_SYMLINK);
        return 20;
    }
    const auto noref = open(MINIOS_LAB_FS_MOUNT_FILE, O_CREAT | O_RDWR | O_TRUNC, 0600);
    if (noref < 0 || !write_text(noref, MINIOS_LAB_FS_MOUNT_TEXT)) {
        if (noref >= 0) {
            close(noref);
        }
        unlink(MINIOS_LAB_FS_MOUNT_SYMLINK);
        return 21;
    }
    close(noref);
    if (syscall(SYS_umount2, MINIOS_LAB_FS_MOUNT_SYMLINK, UMOUNT_NOFOLLOW) != -1 || errno != EINVAL) {
        unlink(MINIOS_LAB_FS_MOUNT_SYMLINK);
        return 22;
    }
    const auto still_mounted = open(MINIOS_LAB_FS_MOUNT_FILE, O_RDONLY);
    if (still_mounted < 0) {
        unlink(MINIOS_LAB_FS_MOUNT_SYMLINK);
        return 23;
    }
    close(still_mounted);
    if (syscall(SYS_umount2, MINIOS_LAB_FS_MOUNT_SYMLINK, 0) != 0) {
        unlink(MINIOS_LAB_FS_MOUNT_SYMLINK);
        return 24;
    }
    if (open(MINIOS_LAB_FS_MOUNT_FILE, O_RDONLY) != -1 || errno != ENOENT) {
        unlink(MINIOS_LAB_FS_MOUNT_SYMLINK);
        return 25;
    }
    unlink(MINIOS_LAB_FS_MOUNT_SYMLINK);
    return 0;
}

int32_t mount_filesystem_grandchild(const char* expected_link) {
    char link[64]{};
    if (!readlink_text("/proc/self/ns/mnt", link, sizeof(link))) {
        return 1;
    }
    if (strcmp(link, expected_link) != 0) {
        return 2;
    }
    return mount_file_matches() ? 0 : 3;
}

bool mount_marker_matches(const char* path, const char* expected) {
    char text[64]{};
    size_t length = 0;
    if (!read_status_text(path, text, sizeof(text), length)) {
        return false;
    }
    return strcmp(text, expected) == 0;
}

bool mount_write_marker(const char* path, const char* text) {
    const auto fd = open(path, O_CREAT | O_RDWR | O_TRUNC, 0600);
    if (fd < 0) {
        return false;
    }
    const auto written = write_text(fd, text);
    close(fd);
    return written;
}

int32_t mount_cross_path_child(int ready_fd, int go_fd) {
    if (syscall(SYS_unshare, MINIOS_LAB_FS_USERNS_NEWNS_FLAG) != 0) {
        return 1;
    }
    if (syscall(SYS_mount, MINIOS_LAB_FS_PROP_CROSS_ROOT, MINIOS_LAB_FS_PROP_CROSS_PEER, nullptr, MS_BIND, nullptr) !=
        0) {
        return 2;
    }
    if (!pipe_write_byte(ready_fd)) {
        return 3;
    }
    if (!pipe_read_byte(go_fd)) {
        return 4;
    }
    if (!mount_marker_matches(MINIOS_LAB_FS_PROP_CROSS_MARKER, MINIOS_LAB_FS_PROP_CROSS_TEXT)) {
        return 5;
    }
    if (!mount_marker_matches(MINIOS_LAB_FS_PROP_CROSS_PEER_MARKER, MINIOS_LAB_FS_PROP_CROSS_TEXT)) {
        return 6;
    }
    if (syscall(SYS_umount2, MINIOS_LAB_FS_PROP_CROSS_PEER_CHILD, 0) != 0) {
        return 7;
    }
    if (open(MINIOS_LAB_FS_PROP_CROSS_MARKER, O_RDONLY) != -1 || errno != ENOENT) {
        return 8;
    }
    if (open(MINIOS_LAB_FS_PROP_CROSS_PEER_MARKER, O_RDONLY) != -1 || errno != ENOENT) {
        return 9;
    }
    return 0;
}

int32_t mount_cross_path_peer_check() {
    (void)mkdir(MINIOS_LAB_FS_PROP_CROSS_ROOT, 0755);
    (void)mkdir(MINIOS_LAB_FS_PROP_CROSS_PEER, 0755);
    if (syscall(SYS_mount, "none", MINIOS_LAB_FS_PROP_CROSS_ROOT, "tmpfs", 0, "") != 0) {
        return 1;
    }
    if (mkdir(MINIOS_LAB_FS_PROP_CROSS_CHILD, 0755) != 0) {
        return 2;
    }
    if (syscall(SYS_mount, nullptr, MINIOS_LAB_FS_PROP_CROSS_ROOT, nullptr, MS_SHARED, nullptr) != 0) {
        return 3;
    }
    int ready[2]{};
    int go[2]{};
    if (pipe(ready) != 0 || pipe(go) != 0) {
        return 4;
    }
    const auto child = fork();
    if (child < 0) {
        return 5;
    }
    if (!child) {
        close(ready[0]);
        close(go[1]);
        _exit(mount_cross_path_child(ready[1], go[0]));
    }
    close(ready[1]);
    close(go[0]);
    if (!pipe_read_byte(ready[0])) {
        return 6;
    }
    if (syscall(SYS_mount, "none", MINIOS_LAB_FS_PROP_CROSS_CHILD, "tmpfs", 0, "") != 0) {
        return 7;
    }
    if (!mount_write_marker(MINIOS_LAB_FS_PROP_CROSS_MARKER, MINIOS_LAB_FS_PROP_CROSS_TEXT)) {
        return 8;
    }
    if (!pipe_write_byte(go[1])) {
        return 9;
    }
    int32_t status = 0;
    if (waitpid(child, &status, 0) != child) {
        return 10;
    }
    if (!WIFEXITED(status) || WEXITSTATUS(status) != 0) {
        return 11;
    }
    if (open(MINIOS_LAB_FS_PROP_CROSS_MARKER, O_RDONLY) != -1 || errno != ENOENT) {
        return 12;
    }
    close(ready[0]);
    close(go[1]);
    if (syscall(SYS_umount2, MINIOS_LAB_FS_PROP_CROSS_ROOT, 0) != 0) {
        return 13;
    }
    rmdir(MINIOS_LAB_FS_PROP_CROSS_CHILD);
    rmdir(MINIOS_LAB_FS_PROP_CROSS_PEER);
    rmdir(MINIOS_LAB_FS_PROP_CROSS_ROOT);
    return 0;
}

int32_t mount_subdir_path_child(int ready_fd, int go_fd) {
    if (syscall(SYS_unshare, MINIOS_LAB_FS_USERNS_NEWNS_FLAG) != 0) {
        return 1;
    }
    if (syscall(SYS_mount, MINIOS_LAB_FS_PROP_SUB_DIR, MINIOS_LAB_FS_PROP_SUB_PEER, nullptr, MS_BIND, nullptr) != 0) {
        return 2;
    }
    if (!pipe_write_byte(ready_fd)) {
        return 3;
    }
    if (!pipe_read_byte(go_fd)) {
        return 4;
    }
    if (!mount_marker_matches(MINIOS_LAB_FS_PROP_SUB_MARKER, MINIOS_LAB_FS_PROP_SUB_TEXT)) {
        return 5;
    }
    if (!mount_marker_matches(MINIOS_LAB_FS_PROP_SUB_PEER_MARKER, MINIOS_LAB_FS_PROP_SUB_TEXT)) {
        return 6;
    }
    return 0;
}

int32_t mount_subdir_path_check() {
    (void)mkdir(MINIOS_LAB_FS_PROP_SUB_ROOT, 0755);
    (void)mkdir(MINIOS_LAB_FS_PROP_SUB_PEER, 0755);
    if (syscall(SYS_mount, "none", MINIOS_LAB_FS_PROP_SUB_ROOT, "tmpfs", 0, "") != 0) {
        return 1;
    }
    if (mkdir(MINIOS_LAB_FS_PROP_SUB_DIR, 0755) != 0) {
        return 2;
    }
    if (syscall(SYS_mount, nullptr, MINIOS_LAB_FS_PROP_SUB_ROOT, nullptr, MS_SHARED, nullptr) != 0) {
        return 3;
    }
    int ready[2]{};
    int go[2]{};
    if (pipe(ready) != 0 || pipe(go) != 0) {
        return 4;
    }
    const auto child = fork();
    if (child < 0) {
        return 5;
    }
    if (!child) {
        close(ready[0]);
        close(go[1]);
        _exit(mount_subdir_path_child(ready[1], go[0]));
    }
    close(ready[1]);
    close(go[0]);
    if (!pipe_read_byte(ready[0])) {
        return 6;
    }
    if (mkdir(MINIOS_LAB_FS_PROP_SUB_CHILD, 0755) != 0) {
        return 7;
    }
    if (syscall(SYS_mount, "none", MINIOS_LAB_FS_PROP_SUB_CHILD, "tmpfs", 0, "") != 0) {
        return 8;
    }
    if (!mount_write_marker(MINIOS_LAB_FS_PROP_SUB_MARKER, MINIOS_LAB_FS_PROP_SUB_TEXT)) {
        return 9;
    }
    if (!pipe_write_byte(go[1])) {
        return 10;
    }
    int32_t status = 0;
    if (waitpid(child, &status, 0) != child) {
        return 11;
    }
    if (!WIFEXITED(status) || WEXITSTATUS(status) != 0) {
        return 12;
    }
    if (!mount_marker_matches(MINIOS_LAB_FS_PROP_SUB_MARKER, MINIOS_LAB_FS_PROP_SUB_TEXT)) {
        return 13;
    }
    close(ready[0]);
    close(go[1]);
    if (syscall(SYS_umount2, MINIOS_LAB_FS_PROP_SUB_CHILD, 0) != 0) {
        return 14;
    }
    if (syscall(SYS_umount2, MINIOS_LAB_FS_PROP_SUB_ROOT, 0) != 0) {
        return 15;
    }
    rmdir(MINIOS_LAB_FS_PROP_SUB_CHILD);
    rmdir(MINIOS_LAB_FS_PROP_SUB_DIR);
    rmdir(MINIOS_LAB_FS_PROP_SUB_PEER);
    rmdir(MINIOS_LAB_FS_PROP_SUB_ROOT);
    return 0;
}

int32_t mount_moved_shared_child(int ready_fd, int go_fd) {
    if (syscall(SYS_unshare, MINIOS_LAB_FS_USERNS_NEWNS_FLAG) != 0) {
        return 1;
    }
    if (syscall(SYS_mount, MINIOS_LAB_FS_PROP_MOVE_ROOT, MINIOS_LAB_FS_PROP_MOVE_TARGET, nullptr, MS_MOVE, nullptr) !=
        0) {
        return 2;
    }
    if (!pipe_write_byte(ready_fd)) {
        return 3;
    }
    if (!pipe_read_byte(go_fd)) {
        return 4;
    }
    if (!mount_marker_matches(MINIOS_LAB_FS_PROP_MOVE_TARGET_MARKER, MINIOS_LAB_FS_PROP_MOVE_TEXT)) {
        return 5;
    }
    return 0;
}

int32_t mount_moved_shared_check() {
    (void)mkdir(MINIOS_LAB_FS_PROP_MOVE_ROOT, 0755);
    (void)mkdir(MINIOS_LAB_FS_PROP_MOVE_TARGET, 0755);
    if (syscall(SYS_mount, "none", MINIOS_LAB_FS_PROP_MOVE_ROOT, "tmpfs", 0, "") != 0) {
        return 1;
    }
    if (mkdir(MINIOS_LAB_FS_PROP_MOVE_CHILD, 0755) != 0) {
        return 2;
    }
    if (syscall(SYS_mount, nullptr, MINIOS_LAB_FS_PROP_MOVE_ROOT, nullptr, MS_SHARED, nullptr) != 0) {
        return 3;
    }
    int ready[2]{};
    int go[2]{};
    if (pipe(ready) != 0 || pipe(go) != 0) {
        return 4;
    }
    const auto child = fork();
    if (child < 0) {
        return 5;
    }
    if (!child) {
        close(ready[0]);
        close(go[1]);
        _exit(mount_moved_shared_child(ready[1], go[0]));
    }
    close(ready[1]);
    close(go[0]);
    if (!pipe_read_byte(ready[0])) {
        return 6;
    }
    if (syscall(SYS_mount, "none", MINIOS_LAB_FS_PROP_MOVE_CHILD, "tmpfs", 0, "") != 0) {
        return 7;
    }
    if (!mount_write_marker(MINIOS_LAB_FS_PROP_MOVE_MARKER, MINIOS_LAB_FS_PROP_MOVE_TEXT)) {
        return 8;
    }
    if (!pipe_write_byte(go[1])) {
        return 9;
    }
    int32_t status = 0;
    if (waitpid(child, &status, 0) != child) {
        return 10;
    }
    if (!WIFEXITED(status) || WEXITSTATUS(status) != 0) {
        return 11;
    }
    close(ready[0]);
    close(go[1]);
    if (syscall(SYS_umount2, MINIOS_LAB_FS_PROP_MOVE_CHILD, 0) != 0) {
        return 12;
    }
    if (syscall(SYS_umount2, MINIOS_LAB_FS_PROP_MOVE_ROOT, 0) != 0) {
        return 13;
    }
    rmdir(MINIOS_LAB_FS_PROP_MOVE_CHILD);
    rmdir(MINIOS_LAB_FS_PROP_MOVE_TARGET);
    rmdir(MINIOS_LAB_FS_PROP_MOVE_ROOT);
    return 0;
}

int32_t mount_mixed_slave_child(int ready_fd, int go_fd) {
    if (syscall(SYS_unshare, MINIOS_LAB_FS_USERNS_NEWNS_FLAG) != 0) {
        return 1;
    }
    if (syscall(SYS_mount, nullptr, MINIOS_LAB_FS_PROP_MIX_ROOT, nullptr, MS_SLAVE, nullptr) != 0) {
        return 2;
    }
    if (syscall(SYS_mount, nullptr, MINIOS_LAB_FS_PROP_MIX_ROOT, nullptr, MS_SHARED, nullptr) != 0) {
        return 3;
    }
    if (syscall(SYS_mount, MINIOS_LAB_FS_PROP_MIX_ROOT, MINIOS_LAB_FS_PROP_MIX_PEER, nullptr, MS_BIND, nullptr) != 0) {
        return 4;
    }
    if (!pipe_write_byte(ready_fd)) {
        return 5;
    }
    if (!pipe_read_byte(go_fd)) {
        return 6;
    }
    if (!mount_marker_matches(MINIOS_LAB_FS_PROP_MIX_MARKER, MINIOS_LAB_FS_PROP_MIX_TEXT)) {
        return 7;
    }
    if (!mount_marker_matches(MINIOS_LAB_FS_PROP_MIX_PEER_MARKER, MINIOS_LAB_FS_PROP_MIX_TEXT)) {
        return 8;
    }
    if (syscall(SYS_umount2, MINIOS_LAB_FS_PROP_MIX_PEER_CHILD, 0) != 0) {
        return 9;
    }
    if (open(MINIOS_LAB_FS_PROP_MIX_MARKER, O_RDONLY) != -1 || errno != ENOENT) {
        return 10;
    }
    if (open(MINIOS_LAB_FS_PROP_MIX_PEER_MARKER, O_RDONLY) != -1 || errno != ENOENT) {
        return 11;
    }
    return 0;
}

int32_t mount_mixed_slave_check() {
    (void)mkdir(MINIOS_LAB_FS_PROP_MIX_ROOT, 0755);
    (void)mkdir(MINIOS_LAB_FS_PROP_MIX_PEER, 0755);
    if (syscall(SYS_mount, "none", MINIOS_LAB_FS_PROP_MIX_ROOT, "tmpfs", 0, "") != 0) {
        return 1;
    }
    if (mkdir(MINIOS_LAB_FS_PROP_MIX_CHILD, 0755) != 0) {
        return 2;
    }
    if (syscall(SYS_mount, nullptr, MINIOS_LAB_FS_PROP_MIX_ROOT, nullptr, MS_SHARED, nullptr) != 0) {
        return 3;
    }
    int ready[2]{};
    int go[2]{};
    if (pipe(ready) != 0 || pipe(go) != 0) {
        return 4;
    }
    const auto child = fork();
    if (child < 0) {
        return 5;
    }
    if (!child) {
        close(ready[0]);
        close(go[1]);
        _exit(mount_mixed_slave_child(ready[1], go[0]));
    }
    close(ready[1]);
    close(go[0]);
    if (!pipe_read_byte(ready[0])) {
        return 6;
    }
    if (syscall(SYS_mount, "none", MINIOS_LAB_FS_PROP_MIX_CHILD, "tmpfs", 0, "") != 0) {
        return 7;
    }
    if (!mount_write_marker(MINIOS_LAB_FS_PROP_MIX_MARKER, MINIOS_LAB_FS_PROP_MIX_TEXT)) {
        return 8;
    }
    if (!pipe_write_byte(go[1])) {
        return 9;
    }
    int32_t status = 0;
    if (waitpid(child, &status, 0) != child) {
        return 10;
    }
    if (!WIFEXITED(status) || WEXITSTATUS(status) != 0) {
        return 11;
    }
    if (!mount_marker_matches(MINIOS_LAB_FS_PROP_MIX_MARKER, MINIOS_LAB_FS_PROP_MIX_TEXT)) {
        return 12;
    }
    close(ready[0]);
    close(go[1]);
    if (syscall(SYS_umount2, MINIOS_LAB_FS_PROP_MIX_CHILD, 0) != 0) {
        return 13;
    }
    if (syscall(SYS_umount2, MINIOS_LAB_FS_PROP_MIX_ROOT, 0) != 0) {
        return 14;
    }
    rmdir(MINIOS_LAB_FS_PROP_MIX_CHILD);
    rmdir(MINIOS_LAB_FS_PROP_MIX_PEER);
    rmdir(MINIOS_LAB_FS_PROP_MIX_ROOT);
    return 0;
}

int32_t mount_recursive_nested_child() {
    if (syscall(SYS_unshare, MINIOS_LAB_FS_USERNS_NEWNS_FLAG) != 0) {
        return 1;
    }
    if (syscall(SYS_mount, "none", MINIOS_LAB_FS_PROP_REC_ROOT, "tmpfs", 0, "") != 0) {
        return 2;
    }
    if (mkdir(MINIOS_LAB_FS_PROP_REC_NESTED, 0755) != 0) {
        return 3;
    }
    if (syscall(SYS_mount, nullptr, MINIOS_LAB_FS_PROP_REC_ROOT, nullptr, MS_SHARED, nullptr) != 0) {
        return 4;
    }
    if (syscall(SYS_mount, "none", MINIOS_LAB_FS_PROP_REC_NESTED, "tmpfs", 0, "") != 0) {
        return 5;
    }
    if (mkdir(MINIOS_LAB_FS_PROP_REC_DEEP, 0755) != 0) {
        return 6;
    }
    if (syscall(SYS_mount, MINIOS_LAB_FS_PROP_REC_ROOT, MINIOS_LAB_FS_PROP_REC_COPY, nullptr, MS_BIND | MS_REC,
                nullptr) != 0) {
        return 7;
    }
    if (syscall(SYS_mount, "none", MINIOS_LAB_FS_PROP_REC_DEEP, "tmpfs", 0, "") != 0) {
        return 8;
    }
    if (!mount_write_marker(MINIOS_LAB_FS_PROP_REC_MARKER, MINIOS_LAB_FS_PROP_REC_TEXT)) {
        return 9;
    }
    if (!mount_marker_matches(MINIOS_LAB_FS_PROP_REC_COPY_MARKER, MINIOS_LAB_FS_PROP_REC_TEXT)) {
        return 10;
    }
    if (syscall(SYS_umount2, MINIOS_LAB_FS_PROP_REC_COPY_DEEP, 0) != 0) {
        return 11;
    }
    if (open(MINIOS_LAB_FS_PROP_REC_MARKER, O_RDONLY) != -1 || errno != ENOENT) {
        return 12;
    }
    return 0;
}

int32_t mount_recursive_nested_check() {
    (void)mkdir(MINIOS_LAB_FS_PROP_REC_ROOT, 0755);
    (void)mkdir(MINIOS_LAB_FS_PROP_REC_COPY, 0755);
    const auto child = fork();
    if (child < 0) {
        return 1;
    }
    if (!child) {
        _exit(mount_recursive_nested_child());
    }
    int32_t status = 0;
    if (waitpid(child, &status, 0) != child) {
        return 2;
    }
    if (!WIFEXITED(status) || WEXITSTATUS(status) != 0) {
        return 3;
    }
    rmdir(MINIOS_LAB_FS_PROP_REC_COPY);
    rmdir(MINIOS_LAB_FS_PROP_REC_ROOT);
    return 0;
}

int32_t mount_umount_control_check() {
    (void)mkdir(MINIOS_LAB_FS_UMOUNT_CONTROL_POINT, 0755);
    if (syscall(SYS_mount, "none", MINIOS_LAB_FS_UMOUNT_CONTROL_POINT, "tmpfs", 0, "") != 0) {
        return 1;
    }
    if (!mount_write_marker(MINIOS_LAB_FS_UMOUNT_CONTROL_PROBE, MINIOS_LAB_FS_UMOUNT_CONTROL_TEXT)) {
        return 2;
    }
    if (syscall(SYS_umount2, MINIOS_LAB_FS_UMOUNT_CONTROL_POINT, MNT_EXPIRE) != -1 || errno != EAGAIN) {
        return 3;
    }
    if (syscall(SYS_umount2, MINIOS_LAB_FS_UMOUNT_CONTROL_POINT, MNT_EXPIRE) != 0) {
        return 4;
    }
    if (open(MINIOS_LAB_FS_UMOUNT_CONTROL_PROBE, O_RDONLY) != -1 || errno != ENOENT) {
        return 5;
    }
    if (syscall(SYS_mount, "none", MINIOS_LAB_FS_UMOUNT_CONTROL_POINT, "tmpfs", 0, "") != 0) {
        return 6;
    }
    if (!mount_write_marker(MINIOS_LAB_FS_UMOUNT_CONTROL_PROBE, MINIOS_LAB_FS_UMOUNT_CONTROL_TEXT)) {
        return 7;
    }
    if (syscall(SYS_umount2, MINIOS_LAB_FS_UMOUNT_CONTROL_POINT, MNT_EXPIRE) != -1 || errno != EAGAIN) {
        return 8;
    }
    if (!mount_marker_matches(MINIOS_LAB_FS_UMOUNT_CONTROL_PROBE, MINIOS_LAB_FS_UMOUNT_CONTROL_TEXT)) {
        return 9;
    }
    if (syscall(SYS_umount2, MINIOS_LAB_FS_UMOUNT_CONTROL_POINT, MNT_EXPIRE) != -1 || errno != EAGAIN) {
        return 10;
    }
    if (syscall(SYS_umount2, MINIOS_LAB_FS_UMOUNT_CONTROL_POINT, MNT_EXPIRE) != 0) {
        return 11;
    }
    if (open(MINIOS_LAB_FS_UMOUNT_CONTROL_PROBE, O_RDONLY) != -1 || errno != ENOENT) {
        return 12;
    }
    if (syscall(SYS_mount, "none", MINIOS_LAB_FS_UMOUNT_CONTROL_POINT, "tmpfs", 0, "") != 0) {
        return 13;
    }
    if (!mount_write_marker(MINIOS_LAB_FS_UMOUNT_CONTROL_PROBE, MINIOS_LAB_FS_UMOUNT_CONTROL_TEXT)) {
        return 14;
    }
    if (chdir(MINIOS_LAB_FS_UMOUNT_CONTROL_POINT) != 0) {
        return 15;
    }
    if (syscall(SYS_umount2, MINIOS_LAB_FS_UMOUNT_CONTROL_POINT, MNT_EXPIRE) != -1 || errno != EBUSY) {
        return 16;
    }
    if (syscall(SYS_umount2, MINIOS_LAB_FS_UMOUNT_CONTROL_POINT, MNT_FORCE) != -1 || errno != EBUSY) {
        return 17;
    }
    if (syscall(SYS_umount2, MINIOS_LAB_FS_UMOUNT_CONTROL_POINT, 0) != -1 || errno != EBUSY) {
        return 18;
    }
    if (chdir("/") != 0) {
        return 19;
    }
    if (syscall(SYS_umount2, MINIOS_LAB_FS_UMOUNT_CONTROL_POINT, MNT_EXPIRE) != -1 || errno != EAGAIN) {
        return 20;
    }
    if (syscall(SYS_umount2, MINIOS_LAB_FS_UMOUNT_CONTROL_POINT, MNT_EXPIRE) != 0) {
        return 21;
    }
    if (syscall(SYS_mount, "none", MINIOS_LAB_FS_UMOUNT_CONTROL_POINT, "tmpfs", 0, "") != 0) {
        return 22;
    }
    if (syscall(SYS_umount2, MINIOS_LAB_FS_UMOUNT_CONTROL_POINT, MNT_EXPIRE | MNT_DETACH) != -1 || errno != EINVAL) {
        return 23;
    }
    if (syscall(SYS_umount2, MINIOS_LAB_FS_UMOUNT_CONTROL_POINT, MNT_EXPIRE | MNT_FORCE) != -1 || errno != EINVAL) {
        return 24;
    }
    if (syscall(SYS_umount2, MINIOS_LAB_FS_UMOUNT_CONTROL_POINT, MNT_FORCE) != 0) {
        return 25;
    }
    if (open(MINIOS_LAB_FS_UMOUNT_CONTROL_PROBE, O_RDONLY) != -1 || errno != ENOENT) {
        return 26;
    }
    if (syscall(SYS_mount, "none", MINIOS_LAB_FS_UMOUNT_CONTROL_POINT, "tmpfs", 0, "") != 0) {
        return 27;
    }
    if (!mount_write_marker(MINIOS_LAB_FS_UMOUNT_CONTROL_PROBE, MINIOS_LAB_FS_UMOUNT_CONTROL_TEXT)) {
        return 28;
    }
    if (chdir(MINIOS_LAB_FS_UMOUNT_CONTROL_POINT) != 0) {
        return 29;
    }
    if (syscall(SYS_umount2, MINIOS_LAB_FS_UMOUNT_CONTROL_POINT, MNT_DETACH) != 0) {
        return 30;
    }
    if (chdir("/") != 0) {
        return 31;
    }
    if (open(MINIOS_LAB_FS_UMOUNT_CONTROL_PROBE, O_RDONLY) != -1 || errno != ENOENT) {
        return 32;
    }
    rmdir(MINIOS_LAB_FS_UMOUNT_CONTROL_POINT);
    return 0;
}

int32_t mount_stacked_check() {
    (void)mkdir(MINIOS_LAB_FS_STACK_POINT, 0755);
    (void)mkdir(MINIOS_LAB_FS_STACK_SOURCE, 0755);
    (void)mkdir(MINIOS_LAB_FS_STACK_PEER, 0755);
    if (syscall(SYS_mount, "none", MINIOS_LAB_FS_STACK_SOURCE, "tmpfs", 0, "") != 0) {
        return 1;
    }
    if (!mount_write_marker(MINIOS_LAB_FS_STACK_SOURCE_FILE, MINIOS_LAB_FS_STACK_LAYER3)) {
        return 1;
    }
    if (syscall(SYS_mount, "none", MINIOS_LAB_FS_STACK_POINT, "tmpfs", 0, "") != 0) {
        return 2;
    }
    if (!mount_write_marker(MINIOS_LAB_FS_STACK_FILE, MINIOS_LAB_FS_STACK_LAYER1)) {
        return 3;
    }
    if (syscall(SYS_mount, "none", MINIOS_LAB_FS_STACK_POINT, "tmpfs", 0, "") != 0) {
        return 4;
    }
    if (open(MINIOS_LAB_FS_STACK_FILE, O_RDONLY) != -1 || errno != ENOENT) {
        return 5;
    }
    if (!mount_write_marker(MINIOS_LAB_FS_STACK_FILE, MINIOS_LAB_FS_STACK_LAYER2)) {
        return 6;
    }
    if (syscall(SYS_mount, MINIOS_LAB_FS_STACK_SOURCE, MINIOS_LAB_FS_STACK_POINT, nullptr, MS_BIND, nullptr) != 0) {
        return 7;
    }
    if (!mount_marker_matches(MINIOS_LAB_FS_STACK_FILE, MINIOS_LAB_FS_STACK_LAYER3)) {
        return 8;
    }
    if (syscall(SYS_umount2, MINIOS_LAB_FS_STACK_POINT, 0) != 0) {
        return 9;
    }
    if (!mount_marker_matches(MINIOS_LAB_FS_STACK_FILE, MINIOS_LAB_FS_STACK_LAYER2)) {
        return 10;
    }
    if (syscall(SYS_umount2, MINIOS_LAB_FS_STACK_POINT, MNT_DETACH) != 0) {
        return 11;
    }
    if (!mount_marker_matches(MINIOS_LAB_FS_STACK_FILE, MINIOS_LAB_FS_STACK_LAYER1)) {
        return 12;
    }
    if (syscall(SYS_mount, nullptr, MINIOS_LAB_FS_STACK_POINT, nullptr, MS_SHARED, nullptr) != 0) {
        return 13;
    }
    if (syscall(SYS_mount, MINIOS_LAB_FS_STACK_POINT, MINIOS_LAB_FS_STACK_PEER, nullptr, MS_BIND, nullptr) != 0) {
        return 14;
    }
    if (!mount_marker_matches(MINIOS_LAB_FS_STACK_PEER_FILE, MINIOS_LAB_FS_STACK_LAYER1)) {
        return 15;
    }
    if (syscall(SYS_mount, "none", MINIOS_LAB_FS_STACK_POINT, "tmpfs", 0, "") != 0) {
        return 16;
    }
    if (!mount_write_marker(MINIOS_LAB_FS_STACK_FILE, MINIOS_LAB_FS_STACK_LAYER2)) {
        return 17;
    }
    if (!mount_marker_matches(MINIOS_LAB_FS_STACK_PEER_FILE, MINIOS_LAB_FS_STACK_LAYER2)) {
        return 18;
    }
    if (syscall(SYS_umount2, MINIOS_LAB_FS_STACK_POINT, 0) != 0) {
        return 19;
    }
    if (!mount_marker_matches(MINIOS_LAB_FS_STACK_FILE, MINIOS_LAB_FS_STACK_LAYER1) ||
        !mount_marker_matches(MINIOS_LAB_FS_STACK_PEER_FILE, MINIOS_LAB_FS_STACK_LAYER1)) {
        return 20;
    }
    (void)syscall(SYS_umount2, MINIOS_LAB_FS_STACK_PEER, 0);
    (void)syscall(SYS_umount2, MINIOS_LAB_FS_STACK_POINT, 0);
    (void)syscall(SYS_umount2, MINIOS_LAB_FS_STACK_SOURCE, 0);
    rmdir(MINIOS_LAB_FS_STACK_SOURCE);
    rmdir(MINIOS_LAB_FS_STACK_POINT);
    rmdir(MINIOS_LAB_FS_STACK_PEER);
    return 0;
}

int32_t mount_size_cleanup(int fd, int32_t code) {
    if (fd >= 0) {
        close(fd);
    }
    (void)syscall(SYS_umount2, MINIOS_LAB_FS_SIZE_POINT, 0);
    (void)rmdir(MINIOS_LAB_FS_SIZE_POINT);
    return code;
}

int32_t mount_size_limit_check() {
    (void)rmdir(MINIOS_LAB_FS_SIZE_POINT);
    if (mkdir(MINIOS_LAB_FS_SIZE_POINT, 0755) != 0) {
        return 1;
    }
    if (syscall(SYS_mount, "none", MINIOS_LAB_FS_SIZE_POINT, "tmpfs", 0, "size=1k") != 0) {
        (void)rmdir(MINIOS_LAB_FS_SIZE_POINT);
        return 3;
    }
    auto fd = open(MINIOS_LAB_FS_SIZE_FILE_A, O_CREAT | O_RDWR | O_TRUNC, 0600);
    if (fd < 0) {
        return mount_size_cleanup(fd, 4);
    }
    static char payload[MINIOS_LAB_FS_SIZE_PAYLOAD_BYTES]{};
    for (size_t i = 0; i < sizeof(payload); ++i) {
        payload[i] = 'a';
    }
    const auto initial = write(fd, "abc", MINIOS_LAB_FS_SIZE_INITIAL_BYTES);
    if (initial != MINIOS_LAB_FS_SIZE_INITIAL_BYTES) {
        return mount_size_cleanup(fd, 5);
    }
    const auto partial = write(fd, payload, sizeof(payload));
    if (partial != MINIOS_LAB_FS_SIZE_PARTIAL_BYTES) {
        return mount_size_cleanup(fd, 6);
    }
    errno = 0;
    const auto denied = write(fd, payload, 1);
    if (denied != -1 || errno != ENOSPC) {
        return mount_size_cleanup(fd, 7);
    }
    const auto overwritten = pwrite(fd, "Z", 1, 0);
    if (overwritten != 1) {
        return mount_size_cleanup(fd, 8);
    }
    if (ftruncate(fd, 0) != 0) {
        return mount_size_cleanup(fd, 9);
    }
    const auto full = pwrite(fd, payload, MINIOS_LAB_FS_SIZE_PAGE_BYTES, 0);
    if (full != static_cast<ssize_t>(MINIOS_LAB_FS_SIZE_PAGE_BYTES)) {
        return mount_size_cleanup(fd, 10);
    }
    errno = 0;
    const auto beyond = pwrite(fd, "?", 1, MINIOS_LAB_FS_SIZE_PAGE_BYTES);
    if (beyond != -1 || errno != ENOSPC) {
        return mount_size_cleanup(fd, 11);
    }
    close(fd);
    fd = -1;
    if (unlink(MINIOS_LAB_FS_SIZE_FILE_A) != 0) {
        return mount_size_cleanup(fd, 12);
    }
    fd = open(MINIOS_LAB_FS_SIZE_FILE_B, O_CREAT | O_RDWR, 0600);
    if (fd < 0) {
        return mount_size_cleanup(fd, 13);
    }
    const auto second_full = write(fd, payload, MINIOS_LAB_FS_SIZE_PAGE_BYTES);
    if (second_full != static_cast<ssize_t>(MINIOS_LAB_FS_SIZE_PAGE_BYTES)) {
        return mount_size_cleanup(fd, 14);
    }
    errno = 0;
    const auto second_beyond = write(fd, payload, 1);
    if (second_beyond != -1 || errno != ENOSPC) {
        return mount_size_cleanup(fd, 15);
    }
    close(fd);
    fd = -1;
    if (syscall(SYS_umount2, MINIOS_LAB_FS_SIZE_POINT, 0) != 0) {
        return mount_size_cleanup(fd, 16);
    }
    if (rmdir(MINIOS_LAB_FS_SIZE_POINT) != 0) {
        return 17;
    }
    return 0;
}

int32_t mount_fstype_options_check() {
    if (!directory_has_entry("/proc", "filesystems")) {
        return 1;
    }
    char filesystems[512]{};
    size_t filesystems_length = 0;
    if (!read_status_text("/proc/filesystems", filesystems, sizeof(filesystems), filesystems_length) ||
        strstr(filesystems, "ramfs") == nullptr) {
        return 2;
    }
    (void)rmdir(MINIOS_LAB_FS_RAMFS_POINT);
    (void)rmdir(MINIOS_LAB_FS_OPTIONS_POINT);
    if (mkdir(MINIOS_LAB_FS_RAMFS_POINT, 0755) != 0) {
        return 3;
    }
    if (mkdir(MINIOS_LAB_FS_OPTIONS_POINT, 0755) != 0) {
        return 3;
    }
    if (syscall(SYS_mount, "none", MINIOS_LAB_FS_RAMFS_POINT, "ramfs", 0, "mode=0700") != 0) {
        (void)rmdir(MINIOS_LAB_FS_RAMFS_POINT);
        (void)rmdir(MINIOS_LAB_FS_OPTIONS_POINT);
        return 4;
    }
    struct stat ramfs_info{};
    const auto ramfs_stat = stat(MINIOS_LAB_FS_RAMFS_POINT, &ramfs_info) == 0;
    if (!ramfs_stat || (ramfs_info.st_mode & 07777) != MINIOS_LAB_FS_OPTIONS_MODE) {
        (void)syscall(SYS_umount2, MINIOS_LAB_FS_RAMFS_POINT, 0);
        (void)rmdir(MINIOS_LAB_FS_RAMFS_POINT);
        (void)rmdir(MINIOS_LAB_FS_OPTIONS_POINT);
        return 5;
    }
    const auto ramfs_fd = open(MINIOS_LAB_FS_RAMFS_FILE, O_CREAT | O_RDWR | O_TRUNC, 0600);
    if (ramfs_fd < 0 || !write_text(ramfs_fd, MINIOS_LAB_FS_RAMFS_TEXT)) {
        if (ramfs_fd >= 0) {
            close(ramfs_fd);
        }
        (void)syscall(SYS_umount2, MINIOS_LAB_FS_RAMFS_POINT, 0);
        (void)rmdir(MINIOS_LAB_FS_RAMFS_POINT);
        (void)rmdir(MINIOS_LAB_FS_OPTIONS_POINT);
        return 6;
    }
    close(ramfs_fd);
    const auto ramfs_read = open(MINIOS_LAB_FS_RAMFS_FILE, O_RDONLY);
    if (ramfs_read < 0 || !read_text(ramfs_read, MINIOS_LAB_FS_RAMFS_TEXT)) {
        if (ramfs_read >= 0) {
            close(ramfs_read);
        }
        (void)syscall(SYS_umount2, MINIOS_LAB_FS_RAMFS_POINT, 0);
        (void)rmdir(MINIOS_LAB_FS_RAMFS_POINT);
        (void)rmdir(MINIOS_LAB_FS_OPTIONS_POINT);
        return 7;
    }
    close(ramfs_read);
    char mounts[4096]{};
    size_t mounts_length = 0;
    if (!read_status_text("/proc/self/mounts", mounts, sizeof(mounts), mounts_length) ||
        strstr(mounts, "ramfs") == nullptr) {
        (void)syscall(SYS_umount2, MINIOS_LAB_FS_RAMFS_POINT, 0);
        (void)rmdir(MINIOS_LAB_FS_RAMFS_POINT);
        (void)rmdir(MINIOS_LAB_FS_OPTIONS_POINT);
        return 8;
    }
    if (syscall(SYS_mount, nullptr, MINIOS_LAB_FS_RAMFS_POINT, nullptr, MS_REMOUNT | MS_RDONLY, nullptr) != 0) {
        (void)syscall(SYS_umount2, MINIOS_LAB_FS_RAMFS_POINT, 0);
        (void)rmdir(MINIOS_LAB_FS_RAMFS_POINT);
        (void)rmdir(MINIOS_LAB_FS_OPTIONS_POINT);
        return 9;
    }
    if (open(MINIOS_LAB_FS_RAMFS_FILE, O_WRONLY) != -1 || errno != EROFS) {
        (void)syscall(SYS_umount2, MINIOS_LAB_FS_RAMFS_POINT, 0);
        (void)rmdir(MINIOS_LAB_FS_RAMFS_POINT);
        (void)rmdir(MINIOS_LAB_FS_OPTIONS_POINT);
        return 10;
    }
    if (syscall(SYS_umount2, MINIOS_LAB_FS_RAMFS_POINT, 0) != 0) {
        (void)rmdir(MINIOS_LAB_FS_RAMFS_POINT);
        (void)rmdir(MINIOS_LAB_FS_OPTIONS_POINT);
        return 11;
    }
    (void)rmdir(MINIOS_LAB_FS_RAMFS_POINT);
    if (syscall(SYS_mount, "none", MINIOS_LAB_FS_OPTIONS_POINT, "tmpfs", 0, "mode=0700,uid=1234,gid=5678") != 0) {
        (void)rmdir(MINIOS_LAB_FS_OPTIONS_POINT);
        return 12;
    }
    struct stat options_info{};
    if (stat(MINIOS_LAB_FS_OPTIONS_POINT, &options_info) != 0) {
        (void)syscall(SYS_umount2, MINIOS_LAB_FS_OPTIONS_POINT, 0);
        (void)rmdir(MINIOS_LAB_FS_OPTIONS_POINT);
        return 13;
    }
    if ((options_info.st_mode & 07777) != MINIOS_LAB_FS_OPTIONS_MODE) {
        (void)syscall(SYS_umount2, MINIOS_LAB_FS_OPTIONS_POINT, 0);
        (void)rmdir(MINIOS_LAB_FS_OPTIONS_POINT);
        return 14;
    }
    if (options_info.st_uid != MINIOS_LAB_FS_OPTIONS_UID || options_info.st_gid != MINIOS_LAB_FS_OPTIONS_GID) {
        (void)syscall(SYS_umount2, MINIOS_LAB_FS_OPTIONS_POINT, 0);
        (void)rmdir(MINIOS_LAB_FS_OPTIONS_POINT);
        return 14;
    }
    const auto options_fd = open(MINIOS_LAB_FS_OPTIONS_FILE, O_CREAT | O_RDWR | O_TRUNC, 0640);
    if (options_fd < 0) {
        (void)syscall(SYS_umount2, MINIOS_LAB_FS_OPTIONS_POINT, 0);
        (void)rmdir(MINIOS_LAB_FS_OPTIONS_POINT);
        return 15;
    }
    close(options_fd);
    struct stat file_info{};
    const auto file_stat = stat(MINIOS_LAB_FS_OPTIONS_FILE, &file_info) == 0;
    if (!file_stat || file_info.st_uid != static_cast<uint32_t>(getuid())) {
        (void)syscall(SYS_umount2, MINIOS_LAB_FS_OPTIONS_POINT, 0);
        (void)rmdir(MINIOS_LAB_FS_OPTIONS_POINT);
        return 16;
    }
    if (file_info.st_gid != static_cast<uint32_t>(getgid())) {
        (void)syscall(SYS_umount2, MINIOS_LAB_FS_OPTIONS_POINT, 0);
        (void)rmdir(MINIOS_LAB_FS_OPTIONS_POINT);
        return 16;
    }
    if (syscall(SYS_umount2, MINIOS_LAB_FS_OPTIONS_POINT, 0) != 0) {
        (void)rmdir(MINIOS_LAB_FS_OPTIONS_POINT);
        return 17;
    }
    (void)rmdir(MINIOS_LAB_FS_OPTIONS_POINT);
    (void)rmdir(MINIOS_LAB_FS_INODES_POINT);
    if (mkdir(MINIOS_LAB_FS_INODES_POINT, 0755) != 0) {
        return 18;
    }
    if (syscall(SYS_mount, "none", MINIOS_LAB_FS_INODES_POINT, "tmpfs", 0, "nr_inodes=2") != 0) {
        (void)rmdir(MINIOS_LAB_FS_INODES_POINT);
        return 19;
    }
    const auto inode_a = open(MINIOS_LAB_FS_INODES_FILE_A, O_CREAT | O_RDWR, 0600);
    if (inode_a < 0) {
        (void)syscall(SYS_umount2, MINIOS_LAB_FS_INODES_POINT, 0);
        (void)rmdir(MINIOS_LAB_FS_INODES_POINT);
        return 20;
    }
    close(inode_a);
    errno = 0;
    const auto inode_b_denied = open(MINIOS_LAB_FS_INODES_FILE_B, O_CREAT | O_RDWR, 0600);
    if (inode_b_denied != -1 || errno != ENOSPC) {
        (void)syscall(SYS_umount2, MINIOS_LAB_FS_INODES_POINT, 0);
        (void)rmdir(MINIOS_LAB_FS_INODES_POINT);
        return 21;
    }
    errno = 0;
    const auto dir_denied = mkdir(MINIOS_LAB_FS_INODES_DIR, 0755);
    if (dir_denied != -1 || errno != ENOSPC) {
        (void)syscall(SYS_umount2, MINIOS_LAB_FS_INODES_POINT, 0);
        (void)rmdir(MINIOS_LAB_FS_INODES_POINT);
        return 22;
    }
    errno = 0;
    const auto link_denied = symlink(MINIOS_LAB_FS_INODES_FILE_A, MINIOS_LAB_FS_INODES_LINK);
    if (link_denied != -1 || errno != ENOSPC) {
        (void)syscall(SYS_umount2, MINIOS_LAB_FS_INODES_POINT, 0);
        (void)rmdir(MINIOS_LAB_FS_INODES_POINT);
        return 23;
    }
    if (unlink(MINIOS_LAB_FS_INODES_FILE_A) != 0) {
        (void)syscall(SYS_umount2, MINIOS_LAB_FS_INODES_POINT, 0);
        (void)rmdir(MINIOS_LAB_FS_INODES_POINT);
        return 24;
    }
    const auto inode_b = open(MINIOS_LAB_FS_INODES_FILE_B, O_CREAT | O_RDWR, 0600);
    if (inode_b < 0) {
        (void)syscall(SYS_umount2, MINIOS_LAB_FS_INODES_POINT, 0);
        (void)rmdir(MINIOS_LAB_FS_INODES_POINT);
        return 25;
    }
    close(inode_b);
    if (syscall(SYS_umount2, MINIOS_LAB_FS_INODES_POINT, 0) != 0) {
        (void)rmdir(MINIOS_LAB_FS_INODES_POINT);
        return 26;
    }
    (void)rmdir(MINIOS_LAB_FS_INODES_POINT);
    const auto size_result = mount_size_limit_check();
    if (size_result) {
        return 40 + size_result;
    }
    return 0;
}

int32_t mount_filesystem_child() {
    char root_ns[64]{};
    if (!readlink_text("/proc/self/ns/mnt", root_ns, sizeof(root_ns))) {
        return 1;
    }
    if (!valid_mnt_ns_link(root_ns)) {
        return 2;
    }
    const auto root_fd = open("/proc/self/ns/mnt", O_RDONLY);
    if (root_fd < 0) {
        return 3;
    }
    if (syscall(SYS_unshare, MINIOS_LAB_FS_USERNS_NEWNS_FLAG) != 0) {
        return 4;
    }
    char child_ns[64]{};
    if (!readlink_text("/proc/self/ns/mnt", child_ns, sizeof(child_ns))) {
        return 5;
    }
    if (!valid_mnt_ns_link(child_ns)) {
        return 6;
    }
    if (strcmp(child_ns, root_ns) == 0) {
        return 7;
    }
    const auto child_fd = open("/proc/self/ns/mnt", O_RDONLY);
    if (child_fd < 0) {
        return 8;
    }
    if (syscall(SYS_mount, "none", MINIOS_LAB_FS_MOUNT_POINT, "tmpfs", 0, "") != 0) {
        return 9;
    }
    const auto file = open(MINIOS_LAB_FS_MOUNT_FILE, O_CREAT | O_RDWR | O_TRUNC, 0644);
    if (file < 0) {
        return 10;
    }
    if (!write_text(file, MINIOS_LAB_FS_MOUNT_TEXT)) {
        close(file);
        return 11;
    }
    close(file);
    if (!mount_file_matches()) {
        return 12;
    }
    char mounts[4096]{};
    size_t mounts_length = 0;
    if (!read_status_text("/proc/mounts", mounts, sizeof(mounts), mounts_length)) {
        return 13;
    }
    if (!strstr(mounts, MINIOS_LAB_FS_MOUNT_POINT)) {
        return 14;
    }
    const auto flags_result = mount_flags_check();
    if (flags_result) {
        return 40 + flags_result;
    }
    const auto bind_result = mount_bind_check();
    if (bind_result) {
        return 60 + bind_result;
    }
    const auto recursive_bind_result = mount_recursive_bind_check();
    if (recursive_bind_result) {
        return 90 + recursive_bind_result;
    }
    const auto move_result = mount_move_check();
    if (move_result) {
        return 120 + move_result;
    }
    const auto unbindable_result = mount_unbindable_check();
    if (unbindable_result) {
        return 150 + unbindable_result;
    }
    const auto propagation_result = mount_propagation_check();
    if (propagation_result) {
        return 70 + propagation_result;
    }
    const auto propagation_private_result = mount_propagation_private_check();
    if (propagation_private_result) {
        return 180 + propagation_private_result;
    }
    const auto propagation_slave_result = mount_propagation_slave_check();
    if (propagation_slave_result) {
        return 200 + propagation_slave_result;
    }
    const auto cross_path_result = mount_cross_path_peer_check();
    if (cross_path_result) {
        return MINIOS_LAB_FS_PROP_CROSS_RETURN_BASE + cross_path_result;
    }
    const auto subdir_path_result = mount_subdir_path_check();
    if (subdir_path_result) {
        return MINIOS_LAB_FS_PROP_SUB_RETURN_BASE + subdir_path_result;
    }
    const auto moved_shared_result = mount_moved_shared_check();
    if (moved_shared_result) {
        return MINIOS_LAB_FS_PROP_MOVE_RETURN_BASE + moved_shared_result;
    }
    const auto mixed_slave_result = mount_mixed_slave_check();
    if (mixed_slave_result) {
        return MINIOS_LAB_FS_PROP_MIX_RETURN_BASE + mixed_slave_result;
    }
    const auto recursive_nested_result = mount_recursive_nested_check();
    if (recursive_nested_result) {
        return MINIOS_LAB_FS_PROP_REC_RETURN_BASE + recursive_nested_result;
    }
    const auto umount_control_result = mount_umount_control_check();
    if (umount_control_result) {
        return MINIOS_LAB_FS_UMOUNT_RETURN_BASE + umount_control_result;
    }
    const auto stacked_result = mount_stacked_check();
    if (stacked_result) {
        return MINIOS_LAB_FS_STACK_RETURN_BASE + stacked_result;
    }
    const auto fstype_result = mount_fstype_options_check();
    if (fstype_result) {
        return MINIOS_LAB_FS_FSTYPE_RETURN_BASE + fstype_result;
    }
    const auto grandchild = fork();
    if (grandchild < 0) {
        return 15;
    }
    if (!grandchild) {
        _exit(mount_filesystem_grandchild(child_ns));
    }
    int32_t status = 0;
    if (waitpid(grandchild, &status, 0) != grandchild) {
        return 16;
    }
    if (!WIFEXITED(status) || WEXITSTATUS(status) != 0) {
        return 17;
    }
    if (syscall(SYS_setns, root_fd, MINIOS_LAB_FS_USERNS_NEWNS_FLAG) != 0) {
        return 18;
    }
    if (open(MINIOS_LAB_FS_MOUNT_FILE, O_RDONLY) != -1 || errno != ENOENT) {
        return 19;
    }
    if (syscall(SYS_setns, child_fd, MINIOS_LAB_FS_USERNS_NEWNS_FLAG) != 0) {
        return 20;
    }
    if (!mount_file_matches()) {
        return 21;
    }
    if (syscall(SYS_umount2, MINIOS_LAB_FS_MOUNT_POINT, 0) != 0) {
        return 22;
    }
    if (open(MINIOS_LAB_FS_MOUNT_FILE, O_RDONLY) != -1 || errno != ENOENT) {
        return 23;
    }
    if (syscall(SYS_umount2, MINIOS_LAB_FS_MOUNT_POINT, 0) != -1 || errno != EINVAL) {
        return 24;
    }
    struct stat target_info{};
    if (stat(MINIOS_LAB_FS_MOUNT_POINT, &target_info) != 0) {
        return 25;
    }
    if (!S_ISDIR(target_info.st_mode)) {
        return 25;
    }
    const auto detach_result = mount_detach_check();
    if (detach_result) {
        return 80 + detach_result;
    }
    if (syscall(SYS_setns, root_fd, MINIOS_LAB_FS_USERNS_NEWNS_FLAG) != 0) {
        return 26;
    }
    if (open(MINIOS_LAB_FS_MOUNT_FILE, O_RDONLY) != -1 || errno != ENOENT) {
        return 27;
    }
    close(root_fd);
    close(child_fd);
    return 0;
}

int32_t run_mount_namespace_setns() {
    char root_ns[64]{};
    if (!readlink_text("/proc/self/ns/mnt", root_ns, sizeof(root_ns))) {
        return 1;
    }
    if (!valid_mnt_ns_link(root_ns)) {
        return 2;
    }
    const auto child = fork();
    if (child < 0) {
        return 3;
    }
    if (!child) {
        _exit(mount_namespace_child());
    }
    int32_t status = 0;
    if (waitpid(child, &status, 0) != child) {
        return 4;
    }
    if (!WIFEXITED(status)) {
        return 5;
    }
    if (WEXITSTATUS(status) != 0) {
        return 100 + WEXITSTATUS(status);
    }
    char after_ns[64]{};
    if (!readlink_text("/proc/self/ns/mnt", after_ns, sizeof(after_ns))) {
        return 6;
    }
    if (strcmp(after_ns, root_ns) != 0) {
        return 7;
    }
    unlink(MINIOS_LAB_FS_MOUNT_FILE);
    (void)rmdir(MINIOS_LAB_FS_MOUNT_POINT);
    if (mkdir(MINIOS_LAB_FS_MOUNT_POINT, 0755) != 0) {
        return 8;
    }
    const auto filesystem_child = fork();
    if (filesystem_child < 0) {
        (void)rmdir(MINIOS_LAB_FS_MOUNT_POINT);
        return 9;
    }
    if (!filesystem_child) {
        _exit(mount_filesystem_child());
    }
    int32_t fs_status = 0;
    if (waitpid(filesystem_child, &fs_status, 0) != filesystem_child) {
        (void)rmdir(MINIOS_LAB_FS_MOUNT_POINT);
        return 10;
    }
    if (!WIFEXITED(fs_status) || WEXITSTATUS(fs_status) != 0) {
        (void)rmdir(MINIOS_LAB_FS_MOUNT_POINT);
        return 100 + (WIFEXITED(fs_status) ? WEXITSTATUS(fs_status) : 100);
    }
    if (open(MINIOS_LAB_FS_MOUNT_FILE, O_RDONLY) != -1 || errno != ENOENT) {
        (void)rmdir(MINIOS_LAB_FS_MOUNT_POINT);
        return 11;
    }
    if (rmdir(MINIOS_LAB_FS_MOUNT_POINT) != 0) {
        return 12;
    }
    if (!readlink_text("/proc/self/ns/mnt", after_ns, sizeof(after_ns))) {
        return 13;
    }
    return strcmp(after_ns, root_ns) == 0 ? 0 : 14;
}

int32_t uts_namespace_grandchild(const char* expected_link) {
    char link[64]{};
    if (!readlink_text("/proc/self/ns/uts", link, sizeof(link))) {
        return 1;
    }
    if (strcmp(link, expected_link) != 0) {
        return 2;
    }
    LabUtsName info{};
    if (syscall(SYS_uname, &info) != 0) {
        return 3;
    }
    if (strcmp(info.nodename, MINIOS_LAB_FS_UTS_HOSTNAME) != 0) {
        return 4;
    }
    if (strcmp(info.domainname, MINIOS_LAB_FS_UTS_DOMAINNAME) != 0) {
        return 5;
    }
    return 0;
}

int32_t uts_namespace_child() {
    if (!directory_has_entry("/proc/self/ns", "uts")) {
        return 1;
    }
    char root_ns[64]{};
    if (!readlink_text("/proc/self/ns/uts", root_ns, sizeof(root_ns))) {
        return 2;
    }
    if (!valid_uts_ns_link(root_ns)) {
        return 3;
    }
    LabUtsName root_info{};
    if (syscall(SYS_uname, &root_info) != 0) {
        return 4;
    }
    if (strcmp(root_info.sysname, "Linux") != 0) {
        return 5;
    }
    if (strcmp(root_info.machine, "riscv64") != 0) {
        return 6;
    }
    if (!root_info.release[0] || !root_info.version[0]) {
        return 7;
    }
    const auto root_fd = open("/proc/self/ns/uts", O_RDONLY);
    if (root_fd < 0) {
        return 8;
    }
    const auto regular_fd = open(MINIOS_LAB_FS_USERNS_OWNED_PATH, O_RDONLY);
    if (regular_fd < 0) {
        return 9;
    }
    if (syscall(SYS_setns, regular_fd, MINIOS_LAB_FS_USERNS_NEWUTS_FLAG) != -1 || errno != EINVAL) {
        return 10;
    }
    if (syscall(SYS_setns, root_fd, MINIOS_LAB_FS_USERNS_NEWUSER_FLAG) != -1 || errno != EINVAL) {
        return 11;
    }
    if (syscall(SYS_setns, root_fd, MINIOS_LAB_FS_USERNS_NEWNS_FLAG) != -1 || errno != EINVAL) {
        return 12;
    }
    if (syscall(SYS_setns, root_fd, MINIOS_LAB_FS_USERNS_NEWUTS_FLAG) != 0) {
        return 13;
    }
    if (syscall(SYS_unshare, MINIOS_LAB_FS_USERNS_NEWUTS_FLAG) != 0) {
        return 14;
    }
    char unshared_ns[64]{};
    if (!readlink_text("/proc/self/ns/uts", unshared_ns, sizeof(unshared_ns))) {
        return 15;
    }
    if (!valid_uts_ns_link(unshared_ns)) {
        return 16;
    }
    if (strcmp(unshared_ns, root_ns) == 0) {
        return 17;
    }
    const auto unshared_fd = open("/proc/self/ns/uts", O_RDONLY);
    if (unshared_fd < 0) {
        return 18;
    }
    LabUtsName inherited{};
    if (syscall(SYS_uname, &inherited) != 0) {
        return 19;
    }
    if (strcmp(inherited.nodename, root_info.nodename) != 0) {
        return 20;
    }
    if (strcmp(inherited.domainname, root_info.domainname) != 0) {
        return 21;
    }
    if (syscall(SYS_sethostname, MINIOS_LAB_FS_UTS_HOSTNAME, MINIOS_LAB_FS_UTS_FIELD_BYTES) != -1 || errno != EINVAL) {
        return 22;
    }
    if (syscall(SYS_sethostname, nullptr, 5) != -1 || errno != EFAULT) {
        return 23;
    }
    const auto hostname_length = strlen(MINIOS_LAB_FS_UTS_HOSTNAME);
    const auto domain_length = strlen(MINIOS_LAB_FS_UTS_DOMAINNAME);
    if (syscall(SYS_sethostname, MINIOS_LAB_FS_UTS_HOSTNAME, hostname_length) != 0) {
        return 24;
    }
    if (syscall(SYS_setdomainname, MINIOS_LAB_FS_UTS_DOMAINNAME, domain_length) != 0) {
        return 25;
    }
    LabUtsName updated{};
    if (syscall(SYS_uname, &updated) != 0) {
        return 26;
    }
    if (strcmp(updated.nodename, MINIOS_LAB_FS_UTS_HOSTNAME) != 0) {
        return 27;
    }
    if (strcmp(updated.domainname, MINIOS_LAB_FS_UTS_DOMAINNAME) != 0) {
        return 28;
    }
    char hostname[MINIOS_LAB_FS_UTS_FIELD_BYTES]{};
    if (gethostname(hostname, sizeof(hostname)) != 0) {
        return 29;
    }
    if (strcmp(hostname, MINIOS_LAB_FS_UTS_HOSTNAME) != 0) {
        return 30;
    }
    char proc_name[256]{};
    size_t proc_length = 0;
    if (!read_status_text("/proc/sys/kernel/hostname", proc_name, sizeof(proc_name), proc_length)) {
        return 46;
    }
    if (strcmp(proc_name, MINIOS_LAB_FS_UTS_HOSTNAME_LINE) != 0) {
        return 47;
    }
    memset(proc_name, 0, sizeof(proc_name));
    if (!read_status_text("/proc/sys/kernel/domainname", proc_name, sizeof(proc_name), proc_length)) {
        return 48;
    }
    if (strcmp(proc_name, MINIOS_LAB_FS_UTS_DOMAINNAME_LINE) != 0) {
        return 49;
    }
    if (!write_text_to_path("/proc/sys/kernel/hostname", MINIOS_LAB_FS_UTS_PROC_HOSTNAME_LINE)) {
        return 50;
    }
    if (syscall(SYS_uname, &updated) != 0) {
        return 51;
    }
    if (strcmp(updated.nodename, MINIOS_LAB_FS_UTS_PROC_HOSTNAME) != 0) {
        return 52;
    }
    if (!write_text_to_path("/proc/sys/kernel/domainname", MINIOS_LAB_FS_UTS_PROC_DOMAINNAME_LINE)) {
        return 53;
    }
    if (syscall(SYS_uname, &updated) != 0) {
        return 54;
    }
    if (strcmp(updated.domainname, MINIOS_LAB_FS_UTS_PROC_DOMAINNAME) != 0) {
        return 55;
    }
    if (!write_text_to_path("/proc/sys/kernel/hostname", MINIOS_LAB_FS_UTS_HOSTNAME_LINE)) {
        return 56;
    }
    if (!write_text_to_path("/proc/sys/kernel/domainname", MINIOS_LAB_FS_UTS_DOMAINNAME_LINE)) {
        return 57;
    }
    if (syscall(SYS_uname, &updated) != 0) {
        return 58;
    }
    if (strcmp(updated.nodename, MINIOS_LAB_FS_UTS_HOSTNAME) != 0) {
        return 59;
    }
    if (strcmp(updated.domainname, MINIOS_LAB_FS_UTS_DOMAINNAME) != 0) {
        return 60;
    }
    const auto grandchild = fork();
    if (grandchild < 0) {
        return 31;
    }
    if (!grandchild) {
        _exit(uts_namespace_grandchild(unshared_ns));
    }
    int32_t status = 0;
    if (waitpid(grandchild, &status, 0) != grandchild) {
        return 32;
    }
    if (!WIFEXITED(status) || WEXITSTATUS(status) != 0) {
        return 33;
    }
    if (syscall(SYS_setns, root_fd, MINIOS_LAB_FS_USERNS_NEWUTS_FLAG) != 0) {
        return 34;
    }
    LabUtsName restored{};
    if (syscall(SYS_uname, &restored) != 0) {
        return 35;
    }
    if (strcmp(restored.nodename, root_info.nodename) != 0) {
        return 36;
    }
    if (strcmp(restored.domainname, root_info.domainname) != 0) {
        return 37;
    }
    char restored_ns[64]{};
    if (!readlink_text("/proc/self/ns/uts", restored_ns, sizeof(restored_ns))) {
        return 38;
    }
    if (strcmp(restored_ns, root_ns) != 0) {
        return 39;
    }
    if (syscall(SYS_setns, unshared_fd, MINIOS_LAB_FS_USERNS_NEWUTS_FLAG) != 0) {
        return 40;
    }
    char reentered_ns[64]{};
    if (!readlink_text("/proc/self/ns/uts", reentered_ns, sizeof(reentered_ns))) {
        return 41;
    }
    if (strcmp(reentered_ns, unshared_ns) != 0) {
        return 42;
    }
    if (syscall(SYS_setns, root_fd, MINIOS_LAB_FS_USERNS_NEWUTS_FLAG) != 0) {
        return 43;
    }
    if (!readlink_text("/proc/self/ns/uts", restored_ns, sizeof(restored_ns))) {
        return 44;
    }
    if (strcmp(restored_ns, root_ns) != 0) {
        return 45;
    }
    close(root_fd);
    close(regular_fd);
    close(unshared_fd);
    return 0;
}

int32_t run_uts_namespace_setns() {
    char root_ns[64]{};
    if (!readlink_text("/proc/self/ns/uts", root_ns, sizeof(root_ns))) {
        return 1;
    }
    if (!valid_uts_ns_link(root_ns)) {
        return 2;
    }
    LabUtsName root_info{};
    if (syscall(SYS_uname, &root_info) != 0) {
        return 3;
    }
    const auto child = fork();
    if (child < 0) {
        return 4;
    }
    if (!child) {
        _exit(uts_namespace_child());
    }
    int32_t status = 0;
    if (waitpid(child, &status, 0) != child) {
        return 5;
    }
    if (!WIFEXITED(status)) {
        return 6;
    }
    if (WEXITSTATUS(status) != 0) {
        return 100 + WEXITSTATUS(status);
    }
    char after_ns[64]{};
    if (!readlink_text("/proc/self/ns/uts", after_ns, sizeof(after_ns))) {
        return 7;
    }
    if (strcmp(after_ns, root_ns) != 0) {
        return 8;
    }
    LabUtsName after{};
    if (syscall(SYS_uname, &after) != 0) {
        return 9;
    }
    if (strcmp(after.nodename, root_info.nodename) != 0 || strcmp(after.domainname, root_info.domainname) != 0) {
        return 10;
    }
    return 0;
}

int32_t ipc_namespace_grandchild(const char* expected_link, int32_t queue_id) {
    char link[64]{};
    if (!readlink_text("/proc/self/ns/ipc", link, sizeof(link))) {
        return 1;
    }
    if (strcmp(link, expected_link) != 0) {
        return 2;
    }
    if (msgget(MINIOS_LAB_FS_IPC_KEY, 0) != queue_id) {
        return 3;
    }
    LabIpcMessage message{};
    const auto length = strlen(MINIOS_LAB_FS_IPC_CHILD_TEXT);
    if (msgrcv(queue_id, &message, sizeof(message.text), MINIOS_LAB_FS_IPC_CHILD_TYPE, 0) !=
        static_cast<ssize_t>(length)) {
        return 4;
    }
    if (message.type != MINIOS_LAB_FS_IPC_CHILD_TYPE) {
        return 5;
    }
    if (memcmp(message.text, MINIOS_LAB_FS_IPC_CHILD_TEXT, length) != 0) {
        return 6;
    }
    return 0;
}

int32_t ipc_namespace_child() {
    if (!directory_has_entry("/proc/self/ns", "ipc")) {
        return 1;
    }
    char root_ns[64]{};
    if (!readlink_text("/proc/self/ns/ipc", root_ns, sizeof(root_ns))) {
        return 2;
    }
    if (!valid_ipc_ns_link(root_ns)) {
        return 3;
    }
    const auto root_fd = open("/proc/self/ns/ipc", O_RDONLY);
    if (root_fd < 0) {
        return 4;
    }
    const auto regular_fd = open(MINIOS_LAB_FS_USERNS_OWNED_PATH, O_RDONLY);
    if (regular_fd < 0) {
        return 5;
    }
    if (syscall(SYS_setns, regular_fd, MINIOS_LAB_FS_USERNS_NEWIPC_FLAG) != -1 || errno != EINVAL) {
        return 6;
    }
    if (syscall(SYS_setns, root_fd, MINIOS_LAB_FS_USERNS_NEWUTS_FLAG) != -1 || errno != EINVAL) {
        return 7;
    }
    if (syscall(SYS_setns, root_fd, MINIOS_LAB_FS_USERNS_NEWUSER_FLAG) != -1 || errno != EINVAL) {
        return 8;
    }
    if (syscall(SYS_setns, root_fd, MINIOS_LAB_FS_USERNS_NEWIPC_FLAG) != 0) {
        return 9;
    }
    if (syscall(SYS_unshare, MINIOS_LAB_FS_USERNS_NEWIPC_FLAG) != 0) {
        return 10;
    }
    char unshared_ns[64]{};
    if (!readlink_text("/proc/self/ns/ipc", unshared_ns, sizeof(unshared_ns))) {
        return 11;
    }
    if (!valid_ipc_ns_link(unshared_ns)) {
        return 12;
    }
    if (strcmp(unshared_ns, root_ns) == 0) {
        return 13;
    }
    const auto unshared_fd = open("/proc/self/ns/ipc", O_RDONLY);
    if (unshared_fd < 0) {
        return 14;
    }
    const auto queue = msgget(MINIOS_LAB_FS_IPC_KEY, IPC_CREAT | IPC_EXCL | 0600);
    if (queue < 0) {
        return 15;
    }
    if (msgget(MINIOS_LAB_FS_IPC_KEY, IPC_CREAT | IPC_EXCL | 0600) != -1 || errno != EEXIST) {
        return 16;
    }
    LabIpcMessage message{};
    if (msgrcv(queue, &message, sizeof(message.text), 0, IPC_NOWAIT) != -1 || errno != ENOMSG) {
        return 17;
    }
    message.type = MINIOS_LAB_FS_IPC_CHILD_TYPE;
    const auto child_length = strlen(MINIOS_LAB_FS_IPC_CHILD_TEXT);
    memcpy(message.text, MINIOS_LAB_FS_IPC_CHILD_TEXT, child_length + 1);
    if (msgsnd(queue, &message, child_length, 0) != 0) {
        return 18;
    }
    msqid_ds status{};
    if (msgctl(queue, IPC_STAT, &status) != 0) {
        return 19;
    }
    if (status.msg_qnum != 1 || status.msg_cbytes != child_length) {
        return 20;
    }
    const auto grandchild = fork();
    if (grandchild < 0) {
        return 21;
    }
    if (!grandchild) {
        _exit(ipc_namespace_grandchild(unshared_ns, queue));
    }
    int32_t wait_status = 0;
    if (waitpid(grandchild, &wait_status, 0) != grandchild) {
        return 22;
    }
    if (!WIFEXITED(wait_status) || WEXITSTATUS(wait_status) != 0) {
        return 23;
    }
    if (msgctl(queue, IPC_STAT, &status) != 0) {
        return 24;
    }
    if (status.msg_qnum != 0 || status.msg_cbytes != 0) {
        return 25;
    }
    if (syscall(SYS_setns, root_fd, MINIOS_LAB_FS_USERNS_NEWIPC_FLAG) != 0) {
        return 26;
    }
    char restored_ns[64]{};
    if (!readlink_text("/proc/self/ns/ipc", restored_ns, sizeof(restored_ns))) {
        return 27;
    }
    if (strcmp(restored_ns, root_ns) != 0) {
        return 28;
    }
    const auto root_queue = msgget(MINIOS_LAB_FS_IPC_KEY, 0);
    if (root_queue < 0) {
        return 29;
    }
    if (msgctl(root_queue, IPC_STAT, &status) != 0) {
        return 30;
    }
    if (status.msg_qnum != 1) {
        return 31;
    }
    memset(&message, 0, sizeof(message));
    message.type = MINIOS_LAB_FS_IPC_REPLY_TYPE;
    const auto reply_length = strlen(MINIOS_LAB_FS_IPC_REPLY_TEXT);
    memcpy(message.text, MINIOS_LAB_FS_IPC_REPLY_TEXT, reply_length + 1);
    if (msgsnd(root_queue, &message, reply_length, 0) != 0) {
        return 32;
    }
    if (syscall(SYS_setns, unshared_fd, MINIOS_LAB_FS_USERNS_NEWIPC_FLAG) != 0) {
        return 33;
    }
    if (!readlink_text("/proc/self/ns/ipc", restored_ns, sizeof(restored_ns))) {
        return 34;
    }
    if (strcmp(restored_ns, unshared_ns) != 0) {
        return 35;
    }
    if (msgget(MINIOS_LAB_FS_IPC_KEY, 0) != queue) {
        return 36;
    }
    memset(&message, 0, sizeof(message));
    message.type = MINIOS_LAB_FS_IPC_PRIVATE_TYPE;
    const auto private_length = strlen(MINIOS_LAB_FS_IPC_PRIVATE_TEXT);
    memcpy(message.text, MINIOS_LAB_FS_IPC_PRIVATE_TEXT, private_length + 1);
    if (msgsnd(queue, &message, private_length, 0) != 0) {
        return 37;
    }
    memset(&message, 0, sizeof(message));
    if (msgrcv(queue, &message, sizeof(message.text), MINIOS_LAB_FS_IPC_PRIVATE_TYPE, 0) !=
        static_cast<ssize_t>(private_length)) {
        return 38;
    }
    if (memcmp(message.text, MINIOS_LAB_FS_IPC_PRIVATE_TEXT, private_length) != 0) {
        return 39;
    }
    if (msgctl(queue, IPC_RMID, nullptr) != 0) {
        return 40;
    }
    if (msgctl(queue, IPC_STAT, &status) != -1 || errno != EINVAL) {
        return 41;
    }
    if (syscall(SYS_setns, root_fd, MINIOS_LAB_FS_USERNS_NEWIPC_FLAG) != 0) {
        return 42;
    }
    if (!readlink_text("/proc/self/ns/ipc", restored_ns, sizeof(restored_ns))) {
        return 43;
    }
    if (strcmp(restored_ns, root_ns) != 0) {
        return 44;
    }
    close(root_fd);
    close(regular_fd);
    close(unshared_fd);
    return 0;
}

int32_t run_ipc_namespace_setns() {
    char root_ns[64]{};
    if (!readlink_text("/proc/self/ns/ipc", root_ns, sizeof(root_ns))) {
        return 1;
    }
    if (!valid_ipc_ns_link(root_ns)) {
        return 2;
    }
    const auto queue = msgget(MINIOS_LAB_FS_IPC_KEY, IPC_CREAT | IPC_EXCL | 0600);
    if (queue < 0) {
        return 3;
    }
    LabIpcMessage message{};
    message.type = MINIOS_LAB_FS_IPC_ROOT_TYPE;
    const auto root_length = strlen(MINIOS_LAB_FS_IPC_ROOT_TEXT);
    memcpy(message.text, MINIOS_LAB_FS_IPC_ROOT_TEXT, root_length + 1);
    if (msgsnd(queue, &message, root_length, 0) != 0) {
        msgctl(queue, IPC_RMID, nullptr);
        return 4;
    }
    const auto child = fork();
    if (child < 0) {
        msgctl(queue, IPC_RMID, nullptr);
        return 5;
    }
    if (!child) {
        _exit(ipc_namespace_child());
    }
    int32_t status = 0;
    if (waitpid(child, &status, 0) != child) {
        msgctl(queue, IPC_RMID, nullptr);
        return 6;
    }
    if (!WIFEXITED(status) || WEXITSTATUS(status) != 0) {
        msgctl(queue, IPC_RMID, nullptr);
        return 100 + (WIFEXITED(status) ? WEXITSTATUS(status) : 100);
    }
    memset(&message, 0, sizeof(message));
    if (msgrcv(queue, &message, sizeof(message.text), MINIOS_LAB_FS_IPC_ROOT_TYPE, 0) !=
        static_cast<ssize_t>(root_length)) {
        msgctl(queue, IPC_RMID, nullptr);
        return 7;
    }
    if (memcmp(message.text, MINIOS_LAB_FS_IPC_ROOT_TEXT, root_length) != 0) {
        msgctl(queue, IPC_RMID, nullptr);
        return 8;
    }
    memset(&message, 0, sizeof(message));
    const auto reply_length = strlen(MINIOS_LAB_FS_IPC_REPLY_TEXT);
    if (msgrcv(queue, &message, sizeof(message.text), MINIOS_LAB_FS_IPC_REPLY_TYPE, 0) !=
        static_cast<ssize_t>(reply_length)) {
        msgctl(queue, IPC_RMID, nullptr);
        return 9;
    }
    if (memcmp(message.text, MINIOS_LAB_FS_IPC_REPLY_TEXT, reply_length) != 0) {
        msgctl(queue, IPC_RMID, nullptr);
        return 10;
    }
    if (msgctl(queue, IPC_RMID, nullptr) != 0) {
        return 11;
    }
    if (msgget(MINIOS_LAB_FS_IPC_KEY, 0) != -1 || errno != ENOENT) {
        return 12;
    }
    char after_ns[64]{};
    if (!readlink_text("/proc/self/ns/ipc", after_ns, sizeof(after_ns))) {
        return 13;
    }
    if (strcmp(after_ns, root_ns) != 0) {
        return 14;
    }
    return 0;
}

int32_t expect_udp_bind(uint16_t port, bool should_succeed, int* kept_fd = nullptr) {
    const auto fd = socket(AF_INET, SOCK_DGRAM, 0);
    if (fd < 0) {
        return 1;
    }
    sockaddr_in address{};
    address.sin_family = AF_INET;
    address.sin_port = htons(port);
    address.sin_addr.s_addr = htonl(INADDR_ANY);
    const auto bound = bind(fd, reinterpret_cast<const sockaddr*>(&address), sizeof(address));
    if (should_succeed) {
        if (bound != 0) {
            close(fd);
            return 2;
        }
        if (kept_fd) {
            *kept_fd = fd;
        } else {
            close(fd);
        }
        return 0;
    }
    if (bound != -1 || errno != EADDRINUSE) {
        close(fd);
        return 3;
    }
    close(fd);
    return 0;
}

int32_t net_namespace_grandchild(const char* expected_link) {
    char link[64]{};
    if (!readlink_text("/proc/self/ns/net", link, sizeof(link))) {
        return 1;
    }
    if (strcmp(link, expected_link) != 0) {
        return 2;
    }
    return expect_udp_bind(MINIOS_LAB_FS_NET_PORT, false);
}

int32_t net_namespace_child(int root_socket_fd) {
    close(root_socket_fd);
    if (!directory_has_entry("/proc/self/ns", "net")) {
        return 1;
    }
    char root_ns[64]{};
    if (!readlink_text("/proc/self/ns/net", root_ns, sizeof(root_ns))) {
        return 2;
    }
    if (!valid_net_ns_link(root_ns)) {
        return 3;
    }
    const auto root_fd = open("/proc/self/ns/net", O_RDONLY);
    if (root_fd < 0) {
        return 4;
    }
    const auto regular_fd = open(MINIOS_LAB_FS_USERNS_OWNED_PATH, O_RDONLY);
    if (regular_fd < 0) {
        return 5;
    }
    if (syscall(SYS_setns, regular_fd, MINIOS_LAB_FS_USERNS_NEWNET_FLAG) != -1 || errno != EINVAL) {
        return 6;
    }
    if (syscall(SYS_setns, root_fd, MINIOS_LAB_FS_USERNS_NEWIPC_FLAG) != -1 || errno != EINVAL) {
        return 7;
    }
    if (syscall(SYS_setns, root_fd, MINIOS_LAB_FS_USERNS_NEWUSER_FLAG) != -1 || errno != EINVAL) {
        return 8;
    }
    if (syscall(SYS_setns, root_fd, MINIOS_LAB_FS_USERNS_NEWNET_FLAG) != 0) {
        return 9;
    }
    if (syscall(SYS_unshare, MINIOS_LAB_FS_USERNS_NEWNET_FLAG) != 0) {
        return 10;
    }
    char child_ns[64]{};
    if (!readlink_text("/proc/self/ns/net", child_ns, sizeof(child_ns))) {
        return 11;
    }
    if (!valid_net_ns_link(child_ns)) {
        return 12;
    }
    if (strcmp(child_ns, root_ns) == 0) {
        return 13;
    }
    const auto child_fd = open("/proc/self/ns/net", O_RDONLY);
    if (child_fd < 0) {
        return 14;
    }
    int ns_socket = -1;
    if (expect_udp_bind(MINIOS_LAB_FS_NET_PORT, true, &ns_socket) != 0) {
        return 15;
    }
    if (expect_udp_bind(MINIOS_LAB_FS_NET_PORT, false) != 0) {
        return 16;
    }
    const auto grandchild = fork();
    if (grandchild < 0) {
        return 17;
    }
    if (!grandchild) {
        _exit(net_namespace_grandchild(child_ns));
    }
    int32_t wait_status = 0;
    if (waitpid(grandchild, &wait_status, 0) != grandchild) {
        return 18;
    }
    if (!WIFEXITED(wait_status) || WEXITSTATUS(wait_status) != 0) {
        return 19;
    }
    if (syscall(SYS_setns, root_fd, MINIOS_LAB_FS_USERNS_NEWNET_FLAG) != 0) {
        return 20;
    }
    char restored_ns[64]{};
    if (!readlink_text("/proc/self/ns/net", restored_ns, sizeof(restored_ns))) {
        return 21;
    }
    if (strcmp(restored_ns, root_ns) != 0) {
        return 22;
    }
    if (expect_udp_bind(MINIOS_LAB_FS_NET_PORT, false) != 0) {
        return 23;
    }
    if (syscall(SYS_setns, child_fd, MINIOS_LAB_FS_USERNS_NEWNET_FLAG) != 0) {
        return 24;
    }
    if (!readlink_text("/proc/self/ns/net", restored_ns, sizeof(restored_ns))) {
        return 25;
    }
    if (strcmp(restored_ns, child_ns) != 0) {
        return 26;
    }
    if (expect_udp_bind(MINIOS_LAB_FS_NET_PORT, false) != 0) {
        return 27;
    }
    close(ns_socket);
    ns_socket = -1;
    int rebound = -1;
    if (expect_udp_bind(MINIOS_LAB_FS_NET_PORT, true, &rebound) != 0) {
        return 28;
    }
    close(rebound);
    if (syscall(SYS_setns, root_fd, MINIOS_LAB_FS_USERNS_NEWNET_FLAG) != 0) {
        return 29;
    }
    if (!readlink_text("/proc/self/ns/net", restored_ns, sizeof(restored_ns))) {
        return 30;
    }
    if (strcmp(restored_ns, root_ns) != 0) {
        return 31;
    }
    close(root_fd);
    close(regular_fd);
    close(child_fd);
    return 0;
}

int32_t run_net_namespace_setns() {
    char root_ns[64]{};
    if (!readlink_text("/proc/self/ns/net", root_ns, sizeof(root_ns))) {
        return 1;
    }
    if (!valid_net_ns_link(root_ns)) {
        return 2;
    }
    int root_socket = -1;
    if (expect_udp_bind(MINIOS_LAB_FS_NET_PORT, true, &root_socket) != 0) {
        return 3;
    }
    if (expect_udp_bind(MINIOS_LAB_FS_NET_PORT, false) != 0) {
        close(root_socket);
        return 4;
    }
    const auto child = fork();
    if (child < 0) {
        close(root_socket);
        return 5;
    }
    if (!child) {
        _exit(net_namespace_child(root_socket));
    }
    int32_t status = 0;
    const auto waited = waitpid(child, &status, 0);
    close(root_socket);
    if (waited != child) {
        return 6;
    }
    if (!WIFEXITED(status)) {
        return 7;
    }
    if (WEXITSTATUS(status) != 0) {
        return 100 + WEXITSTATUS(status);
    }
    char after_ns[64]{};
    if (!readlink_text("/proc/self/ns/net", after_ns, sizeof(after_ns))) {
        return 8;
    }
    if (strcmp(after_ns, root_ns) != 0) {
        return 9;
    }
    return 0;
}

volatile uint64_t g_lab_clone3_expected_tls = 0;
volatile uint32_t g_lab_clone3_parent_pid = 0;
volatile uint32_t g_lab_clone3_parent_tid = 0;
volatile uint32_t* g_lab_clone3_child_tid = nullptr;
volatile int32_t g_lab_clone3_stage = 0;
volatile int32_t g_lab_clone3_go = 0;
volatile int32_t g_lab_clone3_result = 0;

long lab_raw_noarg_syscall(long number) {
    register long a7 asm("a7") = number;
    register long a0 asm("a0") = 0;
    asm volatile("ecall" : "+r"(a0) : "r"(a7) : "memory");
    return a0;
}

[[noreturn]] void lab_raw_exit(long code) {
    register long a7 asm("a7") = SYS_exit;
    register long a0 asm("a0") = code;
    asm volatile("ecall" : : "r"(a0), "r"(a7) : "memory");
    __builtin_unreachable();
}

extern "C" [[noreturn]] void lab_clone3_thread_child_main() {
    uint64_t tls = 0;
    asm volatile("mv %0, tp" : "=r"(tls));
    int32_t result = 0;
    if (tls != g_lab_clone3_expected_tls) {
        result |= 1;
    }
    const auto pid = static_cast<uint32_t>(lab_raw_noarg_syscall(SYS_getpid));
    const auto tid = static_cast<uint32_t>(lab_raw_noarg_syscall(SYS_gettid));
    if (pid != g_lab_clone3_parent_pid) {
        result |= 2;
    }
    if (tid == g_lab_clone3_parent_tid) {
        result |= 4;
    }
    if (!g_lab_clone3_child_tid) {
        result |= 8;
    } else if (*g_lab_clone3_child_tid != tid) {
        result |= 8;
    }
    g_lab_clone3_result = result;
    g_lab_clone3_stage = 1;
    while (!g_lab_clone3_go) {
        asm volatile("" ::: "memory");
    }
    lab_raw_exit(result);
}

int32_t run_clone3_thread_checks() {
    auto* const stack = mmap(nullptr, MINIOS_LAB_FS_USERNS_CLONE3_STACK_BYTES, PROT_READ | PROT_WRITE,
                             MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (stack == MAP_FAILED) {
        return 1;
    }
    volatile uint32_t parent_tid = 0xFFFFFFFFU;
    volatile uint32_t child_tid = 0xFFFFFFFFU;
    g_lab_clone3_expected_tls = MINIOS_LAB_FS_USERNS_CLONE3_TLS_VALUE;
    g_lab_clone3_parent_pid = static_cast<uint32_t>(getpid());
    g_lab_clone3_parent_tid = static_cast<uint32_t>(syscall(SYS_gettid));
    g_lab_clone3_child_tid = &child_tid;
    g_lab_clone3_stage = 0;
    g_lab_clone3_go = 0;
    g_lab_clone3_result = 0;
    LabCloneArgs args{};
    args.flags = MINIOS_LAB_FS_USERNS_CLONE3_CLONE_VM | MINIOS_LAB_FS_USERNS_CLONE3_CLONE_FS |
                 MINIOS_LAB_FS_USERNS_CLONE3_CLONE_FILES | MINIOS_LAB_FS_USERNS_CLONE3_CLONE_SIGHAND |
                 MINIOS_LAB_FS_USERNS_CLONE3_CLONE_THREAD | MINIOS_LAB_FS_USERNS_CLONE3_CLONE_SYSVSEM |
                 MINIOS_LAB_FS_USERNS_CLONE3_CLONE_SETTLS | MINIOS_LAB_FS_USERNS_CLONE3_CLONE_PARENT_SETTID |
                 MINIOS_LAB_FS_USERNS_CLONE3_CLONE_CHILD_SETTID | MINIOS_LAB_FS_USERNS_CLONE3_CLONE_CHILD_CLEARTID;
    args.exit_signal = 0;
    args.stack = reinterpret_cast<uint64_t>(stack);
    args.stack_size = MINIOS_LAB_FS_USERNS_CLONE3_STACK_BYTES;
    args.tls = MINIOS_LAB_FS_USERNS_CLONE3_TLS_VALUE;
    args.parent_tid = reinterpret_cast<uint64_t>(&parent_tid);
    args.child_tid = reinterpret_cast<uint64_t>(&child_tid);
    const auto child = lab_riscv_clone3(&args, sizeof(args));
    if (child < 0) {
        (void)munmap(stack, MINIOS_LAB_FS_USERNS_CLONE3_STACK_BYTES);
        return 2;
    }
    int32_t result = 0;
    if (parent_tid != static_cast<uint32_t>(child)) {
        result = 3;
    }
    if (!result) {
        for (int32_t attempt = 0; attempt < MINIOS_LAB_FS_USERNS_CLONE3_WAIT_ITERATIONS; ++attempt) {
            if (g_lab_clone3_stage == 1) {
                break;
            }
            sched_yield();
        }
        if (g_lab_clone3_stage != 1) {
            result = 5;
        } else if (child_tid != static_cast<uint32_t>(child)) {
            result = 4;
        } else if (g_lab_clone3_result != 0) {
            result = 20 + g_lab_clone3_result;
        }
    }
    if (!result) {
        g_lab_clone3_go = 1;
        asm volatile("" ::: "memory");
        for (int32_t attempt = 0; attempt < MINIOS_LAB_FS_USERNS_CLONE3_WAIT_ITERATIONS; ++attempt) {
            if (child_tid == 0) {
                break;
            }
            sched_yield();
        }
        if (child_tid != 0) {
            result = 6;
        } else if (g_lab_clone3_result != 0) {
            result = 20 + g_lab_clone3_result;
        }
    }
    g_lab_clone3_go = 1;
    (void)munmap(stack, MINIOS_LAB_FS_USERNS_CLONE3_STACK_BYTES);
    return result;
}

int32_t clone3_time_plain_child() {
    char current[64]{};
    char children[64]{};
    if (!readlink_text("/proc/self/ns/time", current, sizeof(current))) {
        return 1;
    }
    if (!valid_time_ns_link(current)) {
        return 2;
    }
    if (strcmp(current, MINIOS_LAB_FS_USERNS_ROOT_TIME_LINK) == 0) {
        return 3;
    }
    if (!readlink_text("/proc/self/ns/time_for_children", children, sizeof(children))) {
        return 4;
    }
    if (!valid_time_ns_link(children)) {
        return 5;
    }
    if (strcmp(children, current) != 0) {
        return 5;
    }
    char offsets[256]{};
    size_t offsets_length = 0;
    if (!read_status_text("/proc/self/timens_offsets", offsets, sizeof(offsets), offsets_length)) {
        return 6;
    }
    if (strstr(offsets, "monotonic") == nullptr) {
        return 7;
    }
    const auto grandchild = fork();
    if (grandchild < 0) {
        return 8;
    }
    if (!grandchild) {
        char inherited[64]{};
        if (!readlink_text("/proc/self/ns/time", inherited, sizeof(inherited))) {
            _exit(1);
        }
        _exit(strcmp(inherited, current) == 0 ? 0 : 2);
    }
    int32_t status = 0;
    if (waitpid(grandchild, &status, 0) != grandchild) {
        return 9;
    }
    if (!WIFEXITED(status)) {
        return 10;
    }
    if (WEXITSTATUS(status) != 0) {
        return 11;
    }
    return 0;
}

int32_t clone3_time_combined_child(const char* root_time, const char* root_mnt, const char* root_uts) {
    char time_link[64]{};
    char time_children[64]{};
    char mnt_link[64]{};
    char uts_link[64]{};
    if (!readlink_text("/proc/self/ns/time", time_link, sizeof(time_link))) {
        return 1;
    }
    if (!readlink_text("/proc/self/ns/time_for_children", time_children, sizeof(time_children))) {
        return 2;
    }
    if (!readlink_text("/proc/self/ns/mnt", mnt_link, sizeof(mnt_link))) {
        return 3;
    }
    if (!readlink_text("/proc/self/ns/uts", uts_link, sizeof(uts_link))) {
        return 4;
    }
    if (strcmp(time_link, root_time) == 0) {
        return 5;
    }
    if (strcmp(time_link, time_children) != 0) {
        return 6;
    }
    if (strcmp(mnt_link, root_mnt) == 0) {
        return 7;
    }
    if (strcmp(uts_link, root_uts) == 0) {
        return 8;
    }
    const auto hostname_length = strlen(MINIOS_LAB_FS_USERNS_CLONE3_HOSTNAME);
    if (syscall(SYS_sethostname, MINIOS_LAB_FS_USERNS_CLONE3_HOSTNAME, hostname_length) != 0) {
        return 9;
    }
    char hostname[65]{};
    if (gethostname(hostname, sizeof(hostname)) != 0) {
        return 10;
    }
    return strcmp(hostname, MINIOS_LAB_FS_USERNS_CLONE3_HOSTNAME) == 0 ? 0 : 11;
}

int32_t wait_clone3_child(pid_t child, int32_t base_code) {
    int32_t status = 0;
    if (waitpid(child, &status, 0) != child) {
        return base_code;
    }
    if (!WIFEXITED(status)) {
        return base_code + 1;
    }
    if (WEXITSTATUS(status) != 0) {
        return base_code + WEXITSTATUS(status);
    }
    return 0;
}

int32_t run_clone3_pidfd_checks() {
    int ready[2]{};
    if (pipe(ready) != 0) {
        return 1;
    }
    LabCloneArgs args{};
    args.flags = MINIOS_LAB_FS_USERNS_CLONE3_CLONE_PIDFD;
    args.exit_signal = MINIOS_LAB_FS_USERNS_SIGCHLD_FLAG;
    uint32_t pidfd = UINT32_MAX;
    args.pidfd = reinterpret_cast<uint64_t>(&pidfd);
    const auto child = syscall(SYS_clone3, &args, sizeof(args));
    if (child < 0) {
        close(ready[0]);
        close(ready[1]);
        return 1;
    }
    if (!child) {
        close(ready[1]);
        char byte = 0;
        (void)read(ready[0], &byte, 1);
        _exit(MINIOS_LAB_FS_USERNS_PIDFD_CHILD_CODE);
    }
    close(ready[0]);
    if (pidfd == UINT32_MAX) {
        close(ready[1]);
        return 2;
    }
    if ((fcntl(static_cast<int32_t>(pidfd), F_GETFD) & FD_CLOEXEC) == 0) {
        close(ready[1]);
        close(static_cast<int32_t>(pidfd));
        return 16;
    }
    if (syscall(SYS_pidfd_send_signal, static_cast<int32_t>(pidfd), 0, 0, 0) != 0) {
        close(ready[1]);
        close(static_cast<int32_t>(pidfd));
        return 3;
    }
    const char go = 1;
    (void)write(ready[1], &go, 1);
    close(ready[1]);
    int32_t status = 0;
    if (waitpid(static_cast<pid_t>(child), &status, 0) != static_cast<pid_t>(child)) {
        close(static_cast<int32_t>(pidfd));
        return 4;
    }
    if (!WIFEXITED(status) || WEXITSTATUS(status) != MINIOS_LAB_FS_USERNS_PIDFD_CHILD_CODE) {
        close(static_cast<int32_t>(pidfd));
        return 5;
    }
    if (syscall(SYS_pidfd_send_signal, static_cast<int32_t>(pidfd), 0, 0, 0) != -1 || errno != ESRCH) {
        close(static_cast<int32_t>(pidfd));
        return 6;
    }
    close(static_cast<int32_t>(pidfd));
    const auto self_fd = syscall(SYS_pidfd_open, getpid(), 0);
    if (self_fd < 0) {
        return 7;
    }
    if ((fcntl(static_cast<int32_t>(self_fd), F_GETFD) & FD_CLOEXEC) == 0) {
        close(static_cast<int32_t>(self_fd));
        return 17;
    }
    if (syscall(SYS_pidfd_send_signal, static_cast<int32_t>(self_fd), 0, 0, 0) != 0) {
        close(static_cast<int32_t>(self_fd));
        return 8;
    }
    close(static_cast<int32_t>(self_fd));
    if (syscall(SYS_pidfd_open, 0, 0) != -1 || errno != EINVAL) {
        return 9;
    }
    if (syscall(SYS_pidfd_open, getpid(), 1) != -1 || errno != EINVAL) {
        return 10;
    }
    uint32_t requested = MINIOS_LAB_FS_USERNS_SET_TID_VALUE;
    args = {};
    args.flags = 0;
    args.exit_signal = MINIOS_LAB_FS_USERNS_SIGCHLD_FLAG;
    args.set_tid = reinterpret_cast<uint64_t>(&requested);
    args.set_tid_size = 1;
    const auto set_tid_child = syscall(SYS_clone3, &args, sizeof(args));
    if (set_tid_child < 0) {
        return 11;
    }
    if (!set_tid_child) {
        _exit(getpid() == static_cast<pid_t>(MINIOS_LAB_FS_USERNS_SET_TID_VALUE) ? 0 : 1);
    }
    if (set_tid_child != static_cast<long>(MINIOS_LAB_FS_USERNS_SET_TID_VALUE)) {
        return 12;
    }
    int32_t set_tid_status = 0;
    if (waitpid(static_cast<pid_t>(set_tid_child), &set_tid_status, 0) != static_cast<pid_t>(set_tid_child)) {
        return 13;
    }
    if (!WIFEXITED(set_tid_status) || WEXITSTATUS(set_tid_status) != 0) {
        return 14;
    }
    args.set_tid_size = 2;
    if (syscall(SYS_clone3, &args, sizeof(args)) != -1 || errno != EINVAL) {
        return 15;
    }
    return 0;
}

int32_t run_pidfd_getfd_checks() {
    int sync_pipe[2]{};
    if (pipe(sync_pipe) != 0) {
        return 1;
    }
    const auto file_fd = open(MINIOS_LAB_FS_PIDFD_GETFD_PATH, O_RDWR | O_CREAT | O_TRUNC, 0600);
    if (file_fd < 0) {
        close(sync_pipe[0]);
        close(sync_pipe[1]);
        return 2;
    }
    const auto text_length = strlen(MINIOS_LAB_FS_PIDFD_GETFD_TEXT);
    if (write(file_fd, MINIOS_LAB_FS_PIDFD_GETFD_TEXT, text_length) != static_cast<ssize_t>(text_length)) {
        close(file_fd);
        close(sync_pipe[0]);
        close(sync_pipe[1]);
        unlink(MINIOS_LAB_FS_PIDFD_GETFD_PATH);
        return 3;
    }
    if (lseek(file_fd, MINIOS_LAB_FS_PIDFD_GETFD_OFFSET, SEEK_SET) != MINIOS_LAB_FS_PIDFD_GETFD_OFFSET) {
        close(file_fd);
        close(sync_pipe[0]);
        close(sync_pipe[1]);
        unlink(MINIOS_LAB_FS_PIDFD_GETFD_PATH);
        return 4;
    }
    const auto child = fork();
    if (child < 0) {
        close(file_fd);
        close(sync_pipe[0]);
        close(sync_pipe[1]);
        unlink(MINIOS_LAB_FS_PIDFD_GETFD_PATH);
        return 5;
    }
    if (!child) {
        close(sync_pipe[1]);
        char byte = 0;
        (void)read(sync_pipe[0], &byte, 1);
        _exit(0);
    }
    close(sync_pipe[0]);
    const auto pidfd = syscall(SYS_pidfd_open, child, 0);
    if (pidfd < 0) {
        close(sync_pipe[1]);
        close(file_fd);
        unlink(MINIOS_LAB_FS_PIDFD_GETFD_PATH);
        return 6;
    }
    const auto duplicate = syscall(SYS_pidfd_getfd, static_cast<int32_t>(pidfd), file_fd, 0);
    if (duplicate < 0) {
        close(static_cast<int32_t>(pidfd));
        close(sync_pipe[1]);
        close(file_fd);
        unlink(MINIOS_LAB_FS_PIDFD_GETFD_PATH);
        return 7;
    }
    if ((fcntl(static_cast<int32_t>(duplicate), F_GETFD) & FD_CLOEXEC) == 0) {
        close(static_cast<int32_t>(duplicate));
        close(static_cast<int32_t>(pidfd));
        close(sync_pipe[1]);
        close(file_fd);
        unlink(MINIOS_LAB_FS_PIDFD_GETFD_PATH);
        return 8;
    }
    char buffer[64]{};
    const auto remaining = text_length - MINIOS_LAB_FS_PIDFD_GETFD_OFFSET;
    const auto received = read(static_cast<int32_t>(duplicate), buffer, remaining);
    if (received != static_cast<ssize_t>(remaining) ||
        strcmp(buffer, MINIOS_LAB_FS_PIDFD_GETFD_TEXT + MINIOS_LAB_FS_PIDFD_GETFD_OFFSET) != 0) {
        close(static_cast<int32_t>(duplicate));
        close(static_cast<int32_t>(pidfd));
        close(sync_pipe[1]);
        close(file_fd);
        unlink(MINIOS_LAB_FS_PIDFD_GETFD_PATH);
        return 9;
    }
    errno = 0;
    if (syscall(SYS_pidfd_getfd, static_cast<int32_t>(pidfd), file_fd, 1) != -1 || errno != EINVAL) {
        close(static_cast<int32_t>(duplicate));
        close(static_cast<int32_t>(pidfd));
        close(sync_pipe[1]);
        close(file_fd);
        unlink(MINIOS_LAB_FS_PIDFD_GETFD_PATH);
        return 10;
    }
    errno = 0;
    if (syscall(SYS_pidfd_getfd, static_cast<int32_t>(pidfd), MINIOS_LAB_FS_PIDFD_GETFD_INVALID_FD, 0) != -1 ||
        errno != EBADF) {
        close(static_cast<int32_t>(duplicate));
        close(static_cast<int32_t>(pidfd));
        close(sync_pipe[1]);
        close(file_fd);
        unlink(MINIOS_LAB_FS_PIDFD_GETFD_PATH);
        return 11;
    }
    errno = 0;
    if (syscall(SYS_pidfd_getfd, file_fd, file_fd, 0) != -1 || errno != EBADF) {
        close(static_cast<int32_t>(duplicate));
        close(static_cast<int32_t>(pidfd));
        close(sync_pipe[1]);
        close(file_fd);
        unlink(MINIOS_LAB_FS_PIDFD_GETFD_PATH);
        return 12;
    }
    close(static_cast<int32_t>(duplicate));
    const char go = 1;
    (void)write(sync_pipe[1], &go, 1);
    close(sync_pipe[1]);
    int32_t status = 0;
    if (waitpid(child, &status, 0) != child) {
        close(static_cast<int32_t>(pidfd));
        close(file_fd);
        unlink(MINIOS_LAB_FS_PIDFD_GETFD_PATH);
        return 13;
    }
    if (!WIFEXITED(status) || WEXITSTATUS(status) != 0) {
        close(static_cast<int32_t>(pidfd));
        close(file_fd);
        unlink(MINIOS_LAB_FS_PIDFD_GETFD_PATH);
        return 13;
    }
    errno = 0;
    if (syscall(SYS_pidfd_getfd, static_cast<int32_t>(pidfd), file_fd, 0) != -1 || errno != ESRCH) {
        close(static_cast<int32_t>(pidfd));
        close(file_fd);
        unlink(MINIOS_LAB_FS_PIDFD_GETFD_PATH);
        return 14;
    }
    close(static_cast<int32_t>(pidfd));
    close(file_fd);
    unlink(MINIOS_LAB_FS_PIDFD_GETFD_PATH);
    return 0;
}

struct LabPidfdSignalRecord {
    int32_t signo;
    int32_t code;
    int32_t error;
    int32_t pid;
    int32_t uid;
    int64_t value;
};

volatile sig_atomic_t g_lab_pidfd_signal_fd = -1;

void lab_pidfd_signal_handler(int32_t, siginfo_t* info, void*) {
    LabPidfdSignalRecord record{};
    if (info != nullptr) {
        record.signo = info->si_signo;
        record.code = info->si_code;
        record.error = info->si_errno;
        record.pid = info->si_pid;
        record.uid = static_cast<int32_t>(info->si_uid);
        record.value = static_cast<int64_t>(reinterpret_cast<intptr_t>(info->si_value.sival_ptr));
    }
    const auto fd = g_lab_pidfd_signal_fd;
    if (fd >= 0) {
        (void)write(static_cast<int32_t>(fd), &record, sizeof(record));
    }
}

struct LabPidfdWorkerContext {
    int32_t release_fd;
    volatile int32_t tid;
};

void* lab_pidfd_worker(void* raw) {
    auto* const context = static_cast<LabPidfdWorkerContext*>(raw);
    context->tid = static_cast<int32_t>(syscall(SYS_gettid));
    char byte = 0;
    ssize_t result = 0;
    do {
        result = read(context->release_fd, &byte, 1);
    } while (result < 0 && errno == EINTR);
    return nullptr;
}

bool procinfo_pidfd_read_signal(int32_t fd, LabPidfdSignalRecord& record) {
    record = {};
    size_t received = 0;
    while (received < sizeof(record)) {
        const auto count = read(fd, reinterpret_cast<char*>(&record) + received, sizeof(record) - received);
        if (count < 0 && errno == EINTR) {
            continue;
        }
        if (count <= 0) {
            return false;
        }
        received += static_cast<size_t>(count);
    }
    return true;
}

bool procinfo_pidfd_expect_signal(int32_t fd, int32_t expected_code, int32_t expected_error, int32_t expected_pid,
                                  int32_t expected_uid, int64_t expected_value) {
    LabPidfdSignalRecord record{};
    if (!procinfo_pidfd_read_signal(fd, record)) {
        return false;
    }
    return record.signo == SIGUSR1 && record.code == expected_code && record.error == expected_error &&
           record.pid == expected_pid && record.uid == expected_uid && record.value == expected_value;
}

int32_t run_pidfd_extended_checks() {
    const auto self_fd = syscall(SYS_pidfd_open, getpid(), 0);
    if (self_fd < 0) {
        return 1;
    }
    const auto self_flags = fcntl(static_cast<int32_t>(self_fd), F_GETFL);
    if (self_flags < 0) {
        return 2;
    }
    if ((self_flags & O_ACCMODE) != O_RDWR) {
        return 2;
    }
    if ((self_flags & O_NONBLOCK) != 0) {
        return 2;
    }
    const auto nonblock_fd = syscall(SYS_pidfd_open, getpid(), MINIOS_LAB_FS_PIDFD_NONBLOCK_FLAG);
    if (nonblock_fd < 0) {
        return 3;
    }
    const auto nonblock_flags = fcntl(static_cast<int32_t>(nonblock_fd), F_GETFL);
    if ((nonblock_flags & (O_ACCMODE | O_NONBLOCK)) != (O_RDWR | O_NONBLOCK)) {
        close(static_cast<int32_t>(nonblock_fd));
        close(static_cast<int32_t>(self_fd));
        return 4;
    }
    if (fcntl(static_cast<int32_t>(nonblock_fd), F_SETFL, 0) != 0) {
        close(static_cast<int32_t>(nonblock_fd));
        close(static_cast<int32_t>(self_fd));
        return 5;
    }
    if ((fcntl(static_cast<int32_t>(nonblock_fd), F_GETFL) & O_NONBLOCK) != 0) {
        close(static_cast<int32_t>(nonblock_fd));
        close(static_cast<int32_t>(self_fd));
        return 6;
    }
    close(static_cast<int32_t>(nonblock_fd));
    errno = 0;
    if (syscall(SYS_pidfd_open, -1, 0) != -1 || errno != EINVAL) {
        close(static_cast<int32_t>(self_fd));
        return 7;
    }
    errno = 0;
    if (syscall(SYS_pidfd_open, getpid(), MINIOS_LAB_FS_PIDFD_OPEN_BAD_FLAG) != -1 || errno != EINVAL) {
        close(static_cast<int32_t>(self_fd));
        return 8;
    }
    int32_t signal_pipe[2]{};
    if (pipe(signal_pipe) != 0) {
        close(static_cast<int32_t>(self_fd));
        return 9;
    }
    struct sigaction old_action{};
    struct sigaction action{};
    action.sa_sigaction = lab_pidfd_signal_handler;
    action.sa_flags = SA_SIGINFO;
    sigemptyset(&action.sa_mask);
    if (sigaction(SIGUSR1, &action, &old_action) != 0) {
        close(signal_pipe[0]);
        close(signal_pipe[1]);
        close(static_cast<int32_t>(self_fd));
        return 10;
    }
    sigset_t old_mask{};
    sigset_t unblock{};
    sigemptyset(&unblock);
    sigaddset(&unblock, SIGUSR1);
    if (sigprocmask(SIG_UNBLOCK, &unblock, &old_mask) != 0) {
        (void)sigaction(SIGUSR1, &old_action, nullptr);
        close(signal_pipe[0]);
        close(signal_pipe[1]);
        close(static_cast<int32_t>(self_fd));
        return 11;
    }
    g_lab_pidfd_signal_fd = signal_pipe[1];
    siginfo_t custom{};
    custom.si_signo = SIGUSR1;
    custom.si_errno = MINIOS_LAB_FS_PIDFD_CUSTOM_ERRNO;
    custom.si_code = MINIOS_LAB_FS_PIDFD_SI_QUEUE;
    custom.si_pid = MINIOS_LAB_FS_PIDFD_CUSTOM_PID;
    custom.si_uid = MINIOS_LAB_FS_PIDFD_CUSTOM_UID;
    custom.si_value.sival_ptr = reinterpret_cast<void*>(MINIOS_LAB_FS_PIDFD_CUSTOM_VALUE);
    if (syscall(SYS_pidfd_send_signal, static_cast<int32_t>(self_fd), SIGUSR1, &custom, 0) != 0) {
        g_lab_pidfd_signal_fd = -1;
        (void)sigprocmask(SIG_SETMASK, &old_mask, nullptr);
        (void)sigaction(SIGUSR1, &old_action, nullptr);
        close(signal_pipe[0]);
        close(signal_pipe[1]);
        close(static_cast<int32_t>(self_fd));
        return 12;
    }
    if (!procinfo_pidfd_expect_signal(signal_pipe[0], MINIOS_LAB_FS_PIDFD_SI_QUEUE, MINIOS_LAB_FS_PIDFD_CUSTOM_ERRNO,
                                      MINIOS_LAB_FS_PIDFD_CUSTOM_PID, MINIOS_LAB_FS_PIDFD_CUSTOM_UID,
                                      static_cast<int64_t>(MINIOS_LAB_FS_PIDFD_CUSTOM_VALUE))) {
        g_lab_pidfd_signal_fd = -1;
        (void)sigprocmask(SIG_SETMASK, &old_mask, nullptr);
        (void)sigaction(SIGUSR1, &old_action, nullptr);
        close(signal_pipe[0]);
        close(signal_pipe[1]);
        close(static_cast<int32_t>(self_fd));
        return 13;
    }
    siginfo_t bad = custom;
    bad.si_signo = SIGUSR2;
    errno = 0;
    if (syscall(SYS_pidfd_send_signal, static_cast<int32_t>(self_fd), SIGUSR1, &bad, 0) != -1 || errno != EINVAL) {
        return 14;
    }
    errno = 0;
    if (syscall(SYS_pidfd_send_signal, static_cast<int32_t>(self_fd), SIGUSR1, reinterpret_cast<void*>(1), 0) != -1 ||
        errno != EFAULT) {
        return 15;
    }
    errno = 0;
    if (syscall(SYS_pidfd_send_signal, static_cast<int32_t>(self_fd), SIGUSR1, nullptr,
                MINIOS_LAB_FS_PIDFD_SIGNAL_BAD_FLAG) != -1 ||
        errno != EINVAL) {
        return 16;
    }
    errno = 0;
    if (syscall(SYS_pidfd_send_signal, static_cast<int32_t>(self_fd), SIGUSR1, nullptr,
                MINIOS_LAB_FS_PIDFD_SIGNAL_TWO_FLAGS) != -1 ||
        errno != EINVAL) {
        return 17;
    }
    errno = 0;
    if (syscall(SYS_pidfd_send_signal, static_cast<int32_t>(self_fd), -1, nullptr, 0) != -1 || errno != EINVAL) {
        return 18;
    }
    errno = 0;
    if (syscall(SYS_pidfd_send_signal, static_cast<int32_t>(self_fd), MINIOS_LAB_FS_PIDFD_BAD_SIGNAL, nullptr, 0) !=
            -1 ||
        errno != EINVAL) {
        return 19;
    }
    custom.si_code = MINIOS_LAB_FS_PIDFD_SI_USER;
    custom.si_errno = 0;
    custom.si_pid = 0;
    custom.si_uid = 0;
    custom.si_value.sival_ptr = nullptr;
    if (syscall(SYS_pidfd_send_signal, static_cast<int32_t>(self_fd), SIGUSR1, &custom, 0) != 0) {
        return 20;
    }
    if (!procinfo_pidfd_expect_signal(signal_pipe[0], MINIOS_LAB_FS_PIDFD_SI_USER, 0, 0, 0, 0)) {
        return 21;
    }
    g_lab_pidfd_signal_fd = -1;
    close(signal_pipe[0]);
    close(signal_pipe[1]);
    if (sigprocmask(SIG_SETMASK, &old_mask, nullptr) != 0) {
        return 22;
    }
    if (sigaction(SIGUSR1, &old_action, nullptr) != 0) {
        return 23;
    }
    close(static_cast<int32_t>(self_fd));

    int32_t ready_pipe[2]{};
    int32_t release_pipe[2]{};
    int32_t joined_pipe[2]{};
    int32_t hold_pipe[2]{};
    int32_t notify_pipe[2]{};
    if (pipe(ready_pipe) != 0 || pipe(release_pipe) != 0) {
        return 24;
    }
    if (pipe(joined_pipe) != 0 || pipe(hold_pipe) != 0) {
        return 24;
    }
    if (pipe(notify_pipe) != 0) {
        return 24;
    }
    const auto child = fork();
    if (child < 0) {
        return 25;
    }
    if (!child) {
        close(ready_pipe[0]);
        close(release_pipe[1]);
        close(joined_pipe[0]);
        close(hold_pipe[1]);
        close(notify_pipe[0]);
        if (setpgid(0, 0) != 0) {
            _exit(1);
        }
        struct sigaction child_action{};
        child_action.sa_sigaction = lab_pidfd_signal_handler;
        child_action.sa_flags = SA_SIGINFO;
        sigemptyset(&child_action.sa_mask);
        if (sigaction(SIGUSR1, &child_action, nullptr) != 0) {
            _exit(2);
        }
        g_lab_pidfd_signal_fd = notify_pipe[1];
        LabPidfdWorkerContext context{release_pipe[0], 0};
        pthread_t worker{};
        if (pthread_create(&worker, nullptr, lab_pidfd_worker, &context) != 0) {
            _exit(3);
        }
        for (uint32_t attempt = 0; attempt < MINIOS_LAB_FS_PIDFD_THREAD_WAIT_LIMIT && context.tid == 0; ++attempt) {
            sched_yield();
        }
        if (context.tid <= 0) {
            _exit(4);
        }
        const int32_t tid = context.tid;
        if (write(ready_pipe[1], &tid, sizeof(tid)) != static_cast<ssize_t>(sizeof(tid))) {
            _exit(5);
        }
        if (pthread_join(worker, nullptr) != 0) {
            _exit(6);
        }
        const char joined = 1;
        if (write(joined_pipe[1], &joined, 1) != 1) {
            _exit(7);
        }
        char byte = 0;
        ssize_t result = 0;
        do {
            result = read(hold_pipe[0], &byte, 1);
        } while (result < 0 && errno == EINTR);
        _exit(0);
    }
    close(ready_pipe[1]);
    close(release_pipe[0]);
    close(joined_pipe[1]);
    close(hold_pipe[0]);
    close(notify_pipe[1]);
    int32_t worker_tid = 0;
    if (read(ready_pipe[0], &worker_tid, sizeof(worker_tid)) != static_cast<ssize_t>(sizeof(worker_tid)) ||
        worker_tid <= 0) {
        kill(child, SIGKILL);
        (void)waitpid(child, nullptr, 0);
        return 26;
    }
    errno = 0;
    if (syscall(SYS_pidfd_open, worker_tid, 0) != -1 || errno != EINVAL) {
        kill(child, SIGKILL);
        (void)waitpid(child, nullptr, 0);
        return 27;
    }
    const auto thread_fd = syscall(SYS_pidfd_open, worker_tid, MINIOS_LAB_FS_PIDFD_THREAD_FLAG);
    if (thread_fd < 0) {
        kill(child, SIGKILL);
        (void)waitpid(child, nullptr, 0);
        return 28;
    }
    const auto thread_flags = fcntl(static_cast<int32_t>(thread_fd), F_GETFL);
    if ((thread_flags & O_EXCL) == 0 || (thread_flags & O_ACCMODE) != O_RDWR) {
        kill(child, SIGKILL);
        (void)waitpid(child, nullptr, 0);
        return 29;
    }
    if ((thread_flags & O_NONBLOCK) != 0) {
        kill(child, SIGKILL);
        (void)waitpid(child, nullptr, 0);
        return 29;
    }
    const auto proc_fd = syscall(SYS_pidfd_open, child, 0);
    if (proc_fd < 0) {
        kill(child, SIGKILL);
        (void)waitpid(child, nullptr, 0);
        return 30;
    }
    const auto proc_flags = fcntl(static_cast<int32_t>(proc_fd), F_GETFL);
    if ((proc_flags & O_EXCL) != 0 || (proc_flags & O_ACCMODE) != O_RDWR) {
        kill(child, SIGKILL);
        (void)waitpid(child, nullptr, 0);
        return 31;
    }
    if ((proc_flags & O_NONBLOCK) != 0) {
        kill(child, SIGKILL);
        (void)waitpid(child, nullptr, 0);
        return 31;
    }
    const auto ep = epoll_create1(0);
    if (ep < 0) {
        kill(child, SIGKILL);
        (void)waitpid(child, nullptr, 0);
        return 32;
    }
    struct epoll_event watch{};
    watch.events = EPOLLIN;
    if (epoll_ctl(ep, EPOLL_CTL_ADD, static_cast<int32_t>(thread_fd), &watch) != 0 ||
        epoll_ctl(ep, EPOLL_CTL_ADD, static_cast<int32_t>(proc_fd), &watch) != 0) {
        kill(child, SIGKILL);
        (void)waitpid(child, nullptr, 0);
        return 33;
    }
    struct epoll_event event{};
    if (epoll_wait(ep, &event, 1, MINIOS_LAB_FS_PIDFD_EPOLL_TIMEOUT_MS) != 0) {
        kill(child, SIGKILL);
        (void)waitpid(child, nullptr, 0);
        return 34;
    }
    const int32_t sender_pid = static_cast<int32_t>(getpid());
    const int32_t sender_uid = static_cast<int32_t>(getuid());
    if (syscall(SYS_pidfd_send_signal, static_cast<int32_t>(proc_fd), SIGUSR1, nullptr, 0) != 0 ||
        !procinfo_pidfd_expect_signal(notify_pipe[0], MINIOS_LAB_FS_PIDFD_SI_USER, 0, sender_pid, sender_uid, 0)) {
        kill(child, SIGKILL);
        (void)waitpid(child, nullptr, 0);
        return 35;
    }
    if (syscall(SYS_pidfd_send_signal, static_cast<int32_t>(proc_fd), SIGUSR1, nullptr,
                MINIOS_LAB_FS_PIDFD_SIGNAL_THREAD_FLAG) != 0 ||
        !procinfo_pidfd_expect_signal(notify_pipe[0], MINIOS_LAB_FS_PIDFD_SI_TKILL, 0, sender_pid, sender_uid, 0)) {
        kill(child, SIGKILL);
        (void)waitpid(child, nullptr, 0);
        return 36;
    }
    if (syscall(SYS_pidfd_send_signal, static_cast<int32_t>(proc_fd), SIGUSR1, nullptr,
                MINIOS_LAB_FS_PIDFD_SIGNAL_THREAD_GROUP_FLAG) != 0 ||
        !procinfo_pidfd_expect_signal(notify_pipe[0], MINIOS_LAB_FS_PIDFD_SI_USER, 0, sender_pid, sender_uid, 0)) {
        kill(child, SIGKILL);
        (void)waitpid(child, nullptr, 0);
        return 37;
    }
    if (syscall(SYS_pidfd_send_signal, static_cast<int32_t>(proc_fd), SIGUSR1, nullptr,
                MINIOS_LAB_FS_PIDFD_SIGNAL_PROCESS_GROUP_FLAG) != 0 ||
        !procinfo_pidfd_expect_signal(notify_pipe[0], MINIOS_LAB_FS_PIDFD_SI_USER, 0, sender_pid, sender_uid, 0)) {
        kill(child, SIGKILL);
        (void)waitpid(child, nullptr, 0);
        return 38;
    }
    siginfo_t custom_signal{};
    custom_signal.si_signo = SIGUSR1;
    custom_signal.si_errno = MINIOS_LAB_FS_PIDFD_CUSTOM_ERRNO;
    custom_signal.si_code = MINIOS_LAB_FS_PIDFD_SI_QUEUE;
    custom_signal.si_pid = MINIOS_LAB_FS_PIDFD_CUSTOM_PID;
    custom_signal.si_uid = MINIOS_LAB_FS_PIDFD_CUSTOM_UID;
    custom_signal.si_value.sival_ptr = reinterpret_cast<void*>(MINIOS_LAB_FS_PIDFD_CUSTOM_VALUE);
    if (syscall(SYS_pidfd_send_signal, static_cast<int32_t>(proc_fd), SIGUSR1, &custom_signal, 0) != 0 ||
        !procinfo_pidfd_expect_signal(notify_pipe[0], MINIOS_LAB_FS_PIDFD_SI_QUEUE, MINIOS_LAB_FS_PIDFD_CUSTOM_ERRNO,
                                      MINIOS_LAB_FS_PIDFD_CUSTOM_PID, MINIOS_LAB_FS_PIDFD_CUSTOM_UID,
                                      static_cast<int64_t>(MINIOS_LAB_FS_PIDFD_CUSTOM_VALUE))) {
        kill(child, SIGKILL);
        (void)waitpid(child, nullptr, 0);
        return 39;
    }
    siginfo_t bad_code = custom_signal;
    bad_code.si_code = MINIOS_LAB_FS_PIDFD_SI_USER;
    errno = 0;
    if (syscall(SYS_pidfd_send_signal, static_cast<int32_t>(proc_fd), SIGUSR1, &bad_code, 0) != -1 || errno != EPERM) {
        kill(child, SIGKILL);
        (void)waitpid(child, nullptr, 0);
        return 40;
    }
    bad_code.si_code = MINIOS_LAB_FS_PIDFD_SI_TKILL;
    errno = 0;
    if (syscall(SYS_pidfd_send_signal, static_cast<int32_t>(proc_fd), SIGUSR1, &bad_code, 0) != -1 || errno != EPERM) {
        kill(child, SIGKILL);
        (void)waitpid(child, nullptr, 0);
        return 41;
    }
    if (syscall(SYS_pidfd_send_signal, static_cast<int32_t>(thread_fd), SIGUSR1, nullptr, 0) != 0 ||
        !procinfo_pidfd_expect_signal(notify_pipe[0], MINIOS_LAB_FS_PIDFD_SI_TKILL, 0, sender_pid, sender_uid, 0)) {
        kill(child, SIGKILL);
        (void)waitpid(child, nullptr, 0);
        return 42;
    }
    const char release = 1;
    if (write(release_pipe[1], &release, 1) != 1) {
        kill(child, SIGKILL);
        (void)waitpid(child, nullptr, 0);
        return 43;
    }
    char joined = 0;
    if (read(joined_pipe[0], &joined, 1) != 1) {
        kill(child, SIGKILL);
        (void)waitpid(child, nullptr, 0);
        return 44;
    }
    bool thread_ready = false;
    for (uint32_t attempt = 0; attempt < MINIOS_LAB_FS_PIDFD_POLL_RETRY_LIMIT; ++attempt) {
        event = {};
        const auto ready = epoll_wait(ep, &event, 1, MINIOS_LAB_FS_PIDFD_EPOLL_TIMEOUT_MS);
        if (ready < 0) {
            break;
        }
        if (ready == 1) {
            if ((event.events & EPOLLIN) != 0) {
                thread_ready = true;
            }
            break;
        }
        sched_yield();
    }
    if (!thread_ready) {
        kill(child, SIGKILL);
        (void)waitpid(child, nullptr, 0);
        return 45;
    }
    if (epoll_ctl(ep, EPOLL_CTL_DEL, static_cast<int32_t>(thread_fd), nullptr) != 0) {
        kill(child, SIGKILL);
        (void)waitpid(child, nullptr, 0);
        return 46;
    }
    if (epoll_wait(ep, &event, 1, MINIOS_LAB_FS_PIDFD_EPOLL_TIMEOUT_MS) != 0) {
        kill(child, SIGKILL);
        (void)waitpid(child, nullptr, 0);
        return 47;
    }
    errno = 0;
    if (syscall(SYS_pidfd_send_signal, static_cast<int32_t>(thread_fd), SIGUSR1, nullptr, 0) != -1 || errno != ESRCH) {
        kill(child, SIGKILL);
        (void)waitpid(child, nullptr, 0);
        return 48;
    }
    if (kill(child, SIGKILL) != 0) {
        return 49;
    }
    int32_t status = 0;
    if (waitpid(child, &status, 0) != child) {
        return 50;
    }
    if (!WIFSIGNALED(status) || WTERMSIG(status) != SIGKILL) {
        return 51;
    }
    if (epoll_wait(ep, &event, 1, MINIOS_LAB_FS_PIDFD_EPOLL_TIMEOUT_MS) != 1) {
        return 52;
    }
    if ((event.events & (EPOLLIN | EPOLLHUP)) != (EPOLLIN | EPOLLHUP)) {
        return 53;
    }
    errno = 0;
    if (syscall(SYS_pidfd_send_signal, static_cast<int32_t>(proc_fd), 0, nullptr, 0) != -1 || errno != ESRCH) {
        return 54;
    }
    close(ep);
    close(static_cast<int32_t>(proc_fd));
    close(static_cast<int32_t>(thread_fd));
    close(ready_pipe[0]);
    close(release_pipe[1]);
    close(joined_pipe[0]);
    close(hold_pipe[1]);
    close(notify_pipe[0]);

    const auto ns_self_fd = syscall(SYS_pidfd_open, getpid(), 0);
    if (ns_self_fd < 0) {
        return 55;
    }
    struct LabPidfdNamespaceCase {
        unsigned long request;
        const char* proc_path;
    };
    const LabPidfdNamespaceCase namespace_cases[] = {
        {MINIOS_LAB_FS_PIDFD_IOCTL_CGROUP_NS, "/proc/self/ns/cgroup"},
        {MINIOS_LAB_FS_PIDFD_IOCTL_IPC_NS, "/proc/self/ns/ipc"},
        {MINIOS_LAB_FS_PIDFD_IOCTL_MNT_NS, "/proc/self/ns/mnt"},
        {MINIOS_LAB_FS_PIDFD_IOCTL_NET_NS, "/proc/self/ns/net"},
        {MINIOS_LAB_FS_PIDFD_IOCTL_PID_NS, "/proc/self/ns/pid"},
        {MINIOS_LAB_FS_PIDFD_IOCTL_PID_FOR_CHILDREN_NS, "/proc/self/ns/pid_for_children"},
        {MINIOS_LAB_FS_PIDFD_IOCTL_TIME_NS, "/proc/self/ns/time"},
        {MINIOS_LAB_FS_PIDFD_IOCTL_TIME_FOR_CHILDREN_NS, "/proc/self/ns/time_for_children"},
        {MINIOS_LAB_FS_PIDFD_IOCTL_USER_NS, "/proc/self/ns/user"},
        {MINIOS_LAB_FS_PIDFD_IOCTL_UTS_NS, "/proc/self/ns/uts"},
    };
    for (const auto& entry : namespace_cases) {
        const auto nsfd = syscall(SYS_ioctl, static_cast<int32_t>(ns_self_fd), entry.request, 0);
        if (nsfd < 0) {
            close(static_cast<int32_t>(ns_self_fd));
            return 56;
        }
        if ((fcntl(static_cast<int32_t>(nsfd), F_GETFD) & FD_CLOEXEC) == 0) {
            close(static_cast<int32_t>(nsfd));
            close(static_cast<int32_t>(ns_self_fd));
            return 57;
        }
        char expected[128]{};
        char actual[128]{};
        char fd_path[128]{};
        if (!format_pid_fd_subpath(fd_path, sizeof(fd_path), static_cast<uint32_t>(getpid()), "/fd/",
                                   static_cast<uint32_t>(nsfd))) {
            close(static_cast<int32_t>(nsfd));
            close(static_cast<int32_t>(ns_self_fd));
            return 58;
        }
        if (!readlink_text(entry.proc_path, expected, sizeof(expected))) {
            close(static_cast<int32_t>(nsfd));
            close(static_cast<int32_t>(ns_self_fd));
            return 58;
        }
        if (!readlink_text(fd_path, actual, sizeof(actual))) {
            close(static_cast<int32_t>(nsfd));
            close(static_cast<int32_t>(ns_self_fd));
            return 58;
        }
        if (strcmp(expected, actual) != 0) {
            close(static_cast<int32_t>(nsfd));
            close(static_cast<int32_t>(ns_self_fd));
            return 58;
        }
        close(static_cast<int32_t>(nsfd));
    }
    char self_fdinfo_path[128]{};
    char self_fdinfo[1024]{};
    size_t self_fdinfo_length = 0;
    if (!format_pid_fd_subpath(self_fdinfo_path, sizeof(self_fdinfo_path), static_cast<uint32_t>(getpid()), "/fdinfo/",
                               static_cast<uint32_t>(ns_self_fd))) {
        close(static_cast<int32_t>(ns_self_fd));
        return 59;
    }
    if (!read_status_text(self_fdinfo_path, self_fdinfo, sizeof(self_fdinfo), self_fdinfo_length)) {
        close(static_cast<int32_t>(ns_self_fd));
        return 59;
    }
    char pid_value[64]{};
    char nspid_value[64]{};
    uint64_t parsed_pid[1]{};
    uint64_t parsed_nspid[1]{};
    if (!status_line(self_fdinfo, "Pid:", pid_value, sizeof(pid_value))) {
        close(static_cast<int32_t>(ns_self_fd));
        return 59;
    }
    if (!status_line(self_fdinfo, "NSpid:", nspid_value, sizeof(nspid_value))) {
        close(static_cast<int32_t>(ns_self_fd));
        return 59;
    }
    if (!parse_leading_numbers(pid_value, parsed_pid, 1)) {
        close(static_cast<int32_t>(ns_self_fd));
        return 59;
    }
    if (!parse_leading_numbers(nspid_value, parsed_nspid, 1)) {
        close(static_cast<int32_t>(ns_self_fd));
        return 59;
    }
    if (parsed_pid[0] != static_cast<uint64_t>(getpid()) || parsed_nspid[0] != static_cast<uint64_t>(getpid())) {
        close(static_cast<int32_t>(ns_self_fd));
        return 59;
    }
    errno = 0;
    if (syscall(SYS_ioctl, static_cast<int32_t>(ns_self_fd), MINIOS_LAB_FS_PIDFD_IOCTL_PID_NS, 1) != -1 ||
        errno != EINVAL) {
        close(static_cast<int32_t>(ns_self_fd));
        return 60;
    }
    errno = 0;
    if (syscall(SYS_ioctl, static_cast<int32_t>(ns_self_fd), MINIOS_LAB_FS_PIDFD_IOCTL_BAD, 0) != -1 ||
        errno != ENOTTY) {
        close(static_cast<int32_t>(ns_self_fd));
        return 61;
    }
    close(static_cast<int32_t>(ns_self_fd));
    int32_t uts_ready[2]{};
    int32_t uts_release[2]{};
    if (pipe(uts_ready) != 0 || pipe(uts_release) != 0) {
        return 62;
    }
    const auto uts_child = fork();
    if (uts_child < 0) {
        close(uts_ready[0]);
        close(uts_ready[1]);
        close(uts_release[0]);
        close(uts_release[1]);
        return 63;
    }
    if (!uts_child) {
        close(uts_ready[0]);
        close(uts_release[1]);
        if (syscall(SYS_unshare, CLONE_NEWUTS) != 0 ||
            sethostname(MINIOS_LAB_FS_PIDFD_UTS_CHILD_HOSTNAME, strlen(MINIOS_LAB_FS_PIDFD_UTS_CHILD_HOSTNAME)) != 0) {
            _exit(1);
        }
        const char ready = 1;
        if (write(uts_ready[1], &ready, 1) != 1) {
            _exit(2);
        }
        char byte = 0;
        ssize_t result = 0;
        do {
            result = read(uts_release[0], &byte, 1);
        } while (result < 0 && errno == EINTR);
        _exit(0);
    }
    close(uts_ready[1]);
    close(uts_release[0]);
    char ready_byte = 0;
    if (read(uts_ready[0], &ready_byte, 1) != 1) {
        kill(uts_child, SIGKILL);
        (void)waitpid(uts_child, nullptr, 0);
        return 64;
    }
    const auto uts_pidfd = syscall(SYS_pidfd_open, uts_child, 0);
    if (uts_pidfd < 0) {
        kill(uts_child, SIGKILL);
        (void)waitpid(uts_child, nullptr, 0);
        return 65;
    }
    const auto uts_nsfd = syscall(SYS_ioctl, static_cast<int32_t>(uts_pidfd), MINIOS_LAB_FS_PIDFD_IOCTL_UTS_NS, 0);
    if (uts_nsfd < 0) {
        close(static_cast<int32_t>(uts_pidfd));
        kill(uts_child, SIGKILL);
        (void)waitpid(uts_child, nullptr, 0);
        return 66;
    }
    char child_uts_path[128]{};
    char child_uts_fd_path[128]{};
    char child_uts_link[128]{};
    char child_uts_fd_link[128]{};
    char self_uts_link[128]{};
    if (!format_pid_subpath(child_uts_path, sizeof(child_uts_path), static_cast<uint32_t>(uts_child), "/ns/uts")) {
        close(static_cast<int32_t>(uts_nsfd));
        close(static_cast<int32_t>(uts_pidfd));
        kill(uts_child, SIGKILL);
        (void)waitpid(uts_child, nullptr, 0);
        return 67;
    }
    if (!format_pid_fd_subpath(child_uts_fd_path, sizeof(child_uts_fd_path), static_cast<uint32_t>(getpid()), "/fd/",
                               static_cast<uint32_t>(uts_nsfd))) {
        close(static_cast<int32_t>(uts_nsfd));
        close(static_cast<int32_t>(uts_pidfd));
        kill(uts_child, SIGKILL);
        (void)waitpid(uts_child, nullptr, 0);
        return 67;
    }
    if (!readlink_text(child_uts_path, child_uts_link, sizeof(child_uts_link))) {
        close(static_cast<int32_t>(uts_nsfd));
        close(static_cast<int32_t>(uts_pidfd));
        kill(uts_child, SIGKILL);
        (void)waitpid(uts_child, nullptr, 0);
        return 67;
    }
    if (!readlink_text(child_uts_fd_path, child_uts_fd_link, sizeof(child_uts_fd_link))) {
        close(static_cast<int32_t>(uts_nsfd));
        close(static_cast<int32_t>(uts_pidfd));
        kill(uts_child, SIGKILL);
        (void)waitpid(uts_child, nullptr, 0);
        return 67;
    }
    if (strcmp(child_uts_link, child_uts_fd_link) != 0) {
        close(static_cast<int32_t>(uts_nsfd));
        close(static_cast<int32_t>(uts_pidfd));
        kill(uts_child, SIGKILL);
        (void)waitpid(uts_child, nullptr, 0);
        return 67;
    }
    if (!readlink_text("/proc/self/ns/uts", self_uts_link, sizeof(self_uts_link))) {
        close(static_cast<int32_t>(uts_nsfd));
        close(static_cast<int32_t>(uts_pidfd));
        kill(uts_child, SIGKILL);
        (void)waitpid(uts_child, nullptr, 0);
        return 67;
    }
    if (strcmp(self_uts_link, child_uts_link) == 0) {
        close(static_cast<int32_t>(uts_nsfd));
        close(static_cast<int32_t>(uts_pidfd));
        kill(uts_child, SIGKILL);
        (void)waitpid(uts_child, nullptr, 0);
        return 67;
    }
    close(static_cast<int32_t>(uts_nsfd));
    const char release_byte = 1;
    (void)write(uts_release[1], &release_byte, 1);
    close(uts_release[1]);
    int32_t uts_status = 0;
    if (waitpid(uts_child, &uts_status, 0) != uts_child) {
        close(static_cast<int32_t>(uts_pidfd));
        return 68;
    }
    if (!WIFEXITED(uts_status)) {
        close(static_cast<int32_t>(uts_pidfd));
        return 68;
    }
    if (WEXITSTATUS(uts_status) != 0) {
        close(static_cast<int32_t>(uts_pidfd));
        return 68;
    }
    errno = 0;
    if (syscall(SYS_ioctl, static_cast<int32_t>(uts_pidfd), MINIOS_LAB_FS_PIDFD_IOCTL_UTS_NS, 0) != -1 ||
        errno != ESRCH) {
        close(static_cast<int32_t>(uts_pidfd));
        return 69;
    }
    close(static_cast<int32_t>(uts_pidfd));
    return 0;
}

int32_t run_clone3_multilevel_set_tid_checks() {
    LabCloneArgs args{};
    args.flags = MINIOS_LAB_FS_USERNS_NEWPID_FLAG;
    args.exit_signal = MINIOS_LAB_FS_USERNS_SIGCHLD_FLAG;
    uint32_t bad_new_ns[2] = {MINIOS_LAB_FS_USERNS_SET_TID_VALUE, MINIOS_LAB_FS_USERNS_SET_TID_NEW_ROOT_VALUE};
    args.set_tid = reinterpret_cast<uint64_t>(bad_new_ns);
    args.set_tid_size = 2;
    errno = 0;
    if (syscall(SYS_clone3, &args, sizeof(args)) != -1 || errno != EINVAL) {
        return 1;
    }
    uint32_t duplicate_root[2] = {1, 1};
    args.set_tid = reinterpret_cast<uint64_t>(duplicate_root);
    errno = 0;
    if (syscall(SYS_clone3, &args, sizeof(args)) != -1 || errno != EEXIST) {
        return 2;
    }
    uint32_t too_many[3] = {1, MINIOS_LAB_FS_USERNS_SET_TID_VALUE, MINIOS_LAB_FS_USERNS_SET_TID_NESTED_ROOT_VALUE};
    args.set_tid = reinterpret_cast<uint64_t>(too_many);
    args.set_tid_size = 3;
    errno = 0;
    if (syscall(SYS_clone3, &args, sizeof(args)) != -1 || errno != EINVAL) {
        return 3;
    }
    uint32_t root_request[2] = {1, MINIOS_LAB_FS_USERNS_SET_TID_NEW_ROOT_VALUE};
    args.flags = MINIOS_LAB_FS_USERNS_NEWPID_FLAG;
    args.exit_signal = MINIOS_LAB_FS_USERNS_SIGCHLD_FLAG;
    args.set_tid = reinterpret_cast<uint64_t>(root_request);
    args.set_tid_size = 2;
    const auto child = syscall(SYS_clone3, &args, sizeof(args));
    if (child < 0) {
        return 4;
    }
    if (!child) {
        if (getpid() != 1 || getppid() != 0) {
            _exit(1);
        }
        uint32_t nested[3] = {1, MINIOS_LAB_FS_USERNS_SET_TID_NESTED_MID_VALUE,
                              MINIOS_LAB_FS_USERNS_SET_TID_NESTED_ROOT_VALUE};
        LabCloneArgs nested_args{};
        nested_args.flags = MINIOS_LAB_FS_USERNS_NEWPID_FLAG;
        nested_args.exit_signal = MINIOS_LAB_FS_USERNS_SIGCHLD_FLAG;
        nested_args.set_tid = reinterpret_cast<uint64_t>(nested);
        nested_args.set_tid_size = 3;
        const auto nested_child = syscall(SYS_clone3, &nested_args, sizeof(nested_args));
        if (nested_child < 0) {
            _exit(2);
        }
        if (!nested_child) {
            _exit(getpid() == 1 && getppid() == 0 ? 0 : 3);
        }
        if (nested_child != static_cast<long>(MINIOS_LAB_FS_USERNS_SET_TID_NESTED_MID_VALUE)) {
            _exit(2);
        }
        int32_t status = 0;
        if (waitpid(static_cast<pid_t>(MINIOS_LAB_FS_USERNS_SET_TID_NESTED_MID_VALUE), &status, 0) !=
            static_cast<pid_t>(MINIOS_LAB_FS_USERNS_SET_TID_NESTED_MID_VALUE)) {
            _exit(4);
        }
        if (!WIFEXITED(status) || WEXITSTATUS(status) != 0) {
            _exit(5);
        }
        _exit(0);
    }
    if (child != static_cast<long>(MINIOS_LAB_FS_USERNS_SET_TID_NEW_ROOT_VALUE)) {
        return 5;
    }
    int32_t status = 0;
    if (waitpid(static_cast<pid_t>(MINIOS_LAB_FS_USERNS_SET_TID_NEW_ROOT_VALUE), &status, 0) !=
        static_cast<pid_t>(MINIOS_LAB_FS_USERNS_SET_TID_NEW_ROOT_VALUE)) {
        return 6;
    }
    if (!WIFEXITED(status) || WEXITSTATUS(status) != 0) {
        return 7;
    }
    return 0;
}

constexpr size_t MINIOS_LAB_FS_CLONE_VM_STACK_BYTES = 64 * 1024;
constexpr size_t MINIOS_LAB_FS_CLONE_VM_MAP_BYTES = 4096;
constexpr uint32_t MINIOS_LAB_FS_CLONE_VM_STAGE_EMPTY = 0;
constexpr uint32_t MINIOS_LAB_FS_CLONE_VM_STAGE_CHILD_MAPPED = 1;
constexpr uint32_t MINIOS_LAB_FS_CLONE_VM_STAGE_PARENT_READY = 2;
constexpr uint32_t MINIOS_LAB_FS_CLONE_VM_STAGE_CHILD_DONE = 3;
constexpr uint32_t MINIOS_LAB_FS_CLONE_VM_PARENT_VALUE = 0x1234ABCDU;
constexpr uint32_t MINIOS_LAB_FS_CLONE_VM_CHILD_VALUE = 0xABCD1234U;
constexpr uint32_t MINIOS_LAB_FS_CLONE_VM_VFORK_VALUE = 0x55AA55AAU;
constexpr uint8_t MINIOS_LAB_FS_CLONE_VM_CHILD_MARKER = 0xA5;
constexpr uint32_t MINIOS_LAB_FS_CLONE_VM_WAIT_ATTEMPTS = 1000000U;

struct LabCloneVmShared {
    volatile uint32_t stage = MINIOS_LAB_FS_CLONE_VM_STAGE_EMPTY;
    volatile int32_t parent_pid = 0;
    volatile int32_t child_pid = 0;
    volatile uint64_t child_mapping = 0;
    volatile uint32_t parent_value = 0;
    volatile uint32_t child_value = 0;
    volatile uint32_t vfork_value = 0;
};

int32_t lab_clone_vm_child_entry(void* raw) {
    auto& shared = *static_cast<LabCloneVmShared*>(raw);
    const auto parent_pid = shared.parent_pid;
    if (getpid() == parent_pid) {
        _exit(1);
    }
    if (getppid() != parent_pid) {
        _exit(2);
    }
    auto* const mapping =
        mmap(nullptr, MINIOS_LAB_FS_CLONE_VM_MAP_BYTES, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (mapping == MAP_FAILED) {
        _exit(3);
    }
    static_cast<volatile uint8_t*>(mapping)[0] = MINIOS_LAB_FS_CLONE_VM_CHILD_MARKER;
    shared.child_mapping = static_cast<uint64_t>(reinterpret_cast<uintptr_t>(mapping));
    shared.child_pid = static_cast<int32_t>(getpid());
    __atomic_store_n(&shared.stage, MINIOS_LAB_FS_CLONE_VM_STAGE_CHILD_MAPPED, __ATOMIC_RELEASE);
    while (__atomic_load_n(&shared.stage, __ATOMIC_ACQUIRE) != MINIOS_LAB_FS_CLONE_VM_STAGE_PARENT_READY) {
        sched_yield();
    }
    if (shared.parent_value != MINIOS_LAB_FS_CLONE_VM_PARENT_VALUE) {
        _exit(4);
    }
    shared.child_value = MINIOS_LAB_FS_CLONE_VM_CHILD_VALUE;
    __atomic_store_n(&shared.stage, MINIOS_LAB_FS_CLONE_VM_STAGE_CHILD_DONE, __ATOMIC_RELEASE);
    _exit(0);
}

int32_t lab_clone_vm_vfork_child_entry(void* raw) {
    auto& shared = *static_cast<LabCloneVmShared*>(raw);
    shared.vfork_value = MINIOS_LAB_FS_CLONE_VM_VFORK_VALUE;
    char path[] = "/musl";
    char argument[] = "ptraceexec";
    char* args[] = {path, argument, nullptr};
    char* env[] = {nullptr};
    execve(path, args, env);
    _exit(5);
}

int32_t run_clone_vm_case(bool use_clone3) {
    auto* const shared_map =
        mmap(nullptr, MINIOS_LAB_FS_CLONE_VM_MAP_BYTES, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    auto* const stack_map =
        mmap(nullptr, MINIOS_LAB_FS_CLONE_VM_STACK_BYTES, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (shared_map == MAP_FAILED || stack_map == MAP_FAILED) {
        if (shared_map != MAP_FAILED) {
            munmap(shared_map, MINIOS_LAB_FS_CLONE_VM_MAP_BYTES);
        }
        if (stack_map != MAP_FAILED) {
            munmap(stack_map, MINIOS_LAB_FS_CLONE_VM_STACK_BYTES);
        }
        return 1;
    }
    auto& shared = *static_cast<LabCloneVmShared*>(shared_map);
    shared = {};
    shared.parent_pid = static_cast<int32_t>(getpid());
    long child = -1;
    if (use_clone3) {
        LabCloneArgs args{};
        args.flags = MINIOS_LAB_FS_USERNS_CLONE3_CLONE_VM;
        args.exit_signal = MINIOS_LAB_FS_USERNS_SIGCHLD_FLAG;
        args.stack = static_cast<uint64_t>(reinterpret_cast<uintptr_t>(stack_map));
        args.stack_size = MINIOS_LAB_FS_CLONE_VM_STACK_BYTES;
        child = lab_riscv_clone_vm_clone3(&args, sizeof(args), lab_clone_vm_child_entry, &shared);
    } else {
        const auto stack_top =
            reinterpret_cast<void*>(reinterpret_cast<uintptr_t>(stack_map) + MINIOS_LAB_FS_CLONE_VM_STACK_BYTES);
        child = lab_riscv_clone_vm_legacy(static_cast<unsigned long>(MINIOS_LAB_FS_USERNS_SIGCHLD_FLAG |
                                                                     MINIOS_LAB_FS_USERNS_CLONE3_CLONE_VM),
                                          stack_top, lab_clone_vm_child_entry, &shared);
    }
    if (child < 0) {
        munmap(shared_map, MINIOS_LAB_FS_CLONE_VM_MAP_BYTES);
        munmap(stack_map, MINIOS_LAB_FS_CLONE_VM_STACK_BYTES);
        return 2;
    }
    uint32_t attempts = 0;
    while (__atomic_load_n(&shared.stage, __ATOMIC_ACQUIRE) != MINIOS_LAB_FS_CLONE_VM_STAGE_CHILD_MAPPED &&
           attempts < MINIOS_LAB_FS_CLONE_VM_WAIT_ATTEMPTS) {
        ++attempts;
        sched_yield();
    }
    if (attempts >= MINIOS_LAB_FS_CLONE_VM_WAIT_ATTEMPTS) {
        kill(static_cast<pid_t>(child), SIGKILL);
        int32_t status = 0;
        (void)waitpid(static_cast<pid_t>(child), &status, 0);
        munmap(shared_map, MINIOS_LAB_FS_CLONE_VM_MAP_BYTES);
        munmap(stack_map, MINIOS_LAB_FS_CLONE_VM_STACK_BYTES);
        return 3;
    }
    if (shared.child_pid == shared.parent_pid) {
        kill(static_cast<pid_t>(child), SIGKILL);
        int32_t status = 0;
        (void)waitpid(static_cast<pid_t>(child), &status, 0);
        munmap(shared_map, MINIOS_LAB_FS_CLONE_VM_MAP_BYTES);
        munmap(stack_map, MINIOS_LAB_FS_CLONE_VM_STACK_BYTES);
        return 4;
    }
    const auto mapping = reinterpret_cast<const volatile uint8_t*>(static_cast<uintptr_t>(shared.child_mapping));
    if (!mapping || mapping[0] != MINIOS_LAB_FS_CLONE_VM_CHILD_MARKER) {
        kill(static_cast<pid_t>(child), SIGKILL);
        int32_t status = 0;
        (void)waitpid(static_cast<pid_t>(child), &status, 0);
        munmap(shared_map, MINIOS_LAB_FS_CLONE_VM_MAP_BYTES);
        munmap(stack_map, MINIOS_LAB_FS_CLONE_VM_STACK_BYTES);
        return 5;
    }
    shared.parent_value = MINIOS_LAB_FS_CLONE_VM_PARENT_VALUE;
    __atomic_store_n(&shared.stage, MINIOS_LAB_FS_CLONE_VM_STAGE_PARENT_READY, __ATOMIC_RELEASE);
    attempts = 0;
    while (__atomic_load_n(&shared.stage, __ATOMIC_ACQUIRE) != MINIOS_LAB_FS_CLONE_VM_STAGE_CHILD_DONE &&
           attempts < MINIOS_LAB_FS_CLONE_VM_WAIT_ATTEMPTS) {
        ++attempts;
        sched_yield();
    }
    if (attempts >= MINIOS_LAB_FS_CLONE_VM_WAIT_ATTEMPTS || shared.child_value != MINIOS_LAB_FS_CLONE_VM_CHILD_VALUE) {
        kill(static_cast<pid_t>(child), SIGKILL);
        int32_t status = 0;
        (void)waitpid(static_cast<pid_t>(child), &status, 0);
        munmap(shared_map, MINIOS_LAB_FS_CLONE_VM_MAP_BYTES);
        munmap(stack_map, MINIOS_LAB_FS_CLONE_VM_STACK_BYTES);
        return 6;
    }
    int32_t status = 0;
    const auto reaped = waitpid(static_cast<pid_t>(child), &status, 0);
    munmap(shared_map, MINIOS_LAB_FS_CLONE_VM_MAP_BYTES);
    munmap(stack_map, MINIOS_LAB_FS_CLONE_VM_STACK_BYTES);
    if (reaped != static_cast<pid_t>(child)) {
        return 7;
    }
    if (!WIFEXITED(status) || WEXITSTATUS(status) != 0) {
        return 8;
    }
    return 0;
}

int32_t run_clone_vm_vfork_case() {
    auto* const shared_map =
        mmap(nullptr, MINIOS_LAB_FS_CLONE_VM_MAP_BYTES, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    auto* const stack_map =
        mmap(nullptr, MINIOS_LAB_FS_CLONE_VM_STACK_BYTES, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (shared_map == MAP_FAILED || stack_map == MAP_FAILED) {
        if (shared_map != MAP_FAILED) {
            munmap(shared_map, MINIOS_LAB_FS_CLONE_VM_MAP_BYTES);
        }
        if (stack_map != MAP_FAILED) {
            munmap(stack_map, MINIOS_LAB_FS_CLONE_VM_STACK_BYTES);
        }
        return 1;
    }
    auto& shared = *static_cast<LabCloneVmShared*>(shared_map);
    shared = {};
    const auto stack_top =
        reinterpret_cast<void*>(reinterpret_cast<uintptr_t>(stack_map) + MINIOS_LAB_FS_CLONE_VM_STACK_BYTES);
    const auto child = lab_riscv_clone_vm_legacy(static_cast<unsigned long>(MINIOS_LAB_FS_USERNS_SIGCHLD_FLAG |
                                                                            MINIOS_LAB_FS_USERNS_CLONE3_CLONE_VM |
                                                                            MINIOS_LAB_FS_CLONE_VFORK_FLAG),
                                                 stack_top, lab_clone_vm_vfork_child_entry, &shared);
    if (child < 0) {
        munmap(shared_map, MINIOS_LAB_FS_CLONE_VM_MAP_BYTES);
        munmap(stack_map, MINIOS_LAB_FS_CLONE_VM_STACK_BYTES);
        return 2;
    }
    if (shared.vfork_value != MINIOS_LAB_FS_CLONE_VM_VFORK_VALUE) {
        kill(static_cast<pid_t>(child), SIGKILL);
        int32_t status = 0;
        (void)waitpid(static_cast<pid_t>(child), &status, 0);
        munmap(shared_map, MINIOS_LAB_FS_CLONE_VM_MAP_BYTES);
        munmap(stack_map, MINIOS_LAB_FS_CLONE_VM_STACK_BYTES);
        return 3;
    }
    int32_t status = 0;
    const auto reaped = waitpid(static_cast<pid_t>(child), &status, 0);
    munmap(shared_map, MINIOS_LAB_FS_CLONE_VM_MAP_BYTES);
    munmap(stack_map, MINIOS_LAB_FS_CLONE_VM_STACK_BYTES);
    if (reaped != static_cast<pid_t>(child)) {
        return 4;
    }
    if (!WIFEXITED(status) || WEXITSTATUS(status) != 0) {
        return 5;
    }
    return 0;
}

int32_t run_clone_vm_checks() {
    LabCloneArgs invalid{};
    invalid.flags = MINIOS_LAB_FS_USERNS_CLONE3_CLONE_VM;
    invalid.exit_signal = MINIOS_LAB_FS_USERNS_SIGCHLD_FLAG;
    invalid.stack = 1;
    invalid.stack_size = 0;
    if (syscall(SYS_clone3, &invalid, sizeof(invalid)) != -1 || errno != EINVAL) {
        return 1;
    }
    if (syscall(SYS_clone, static_cast<long>(SIGCHLD | MINIOS_LAB_FS_USERNS_CLONE3_CLONE_SIGHAND), 0, 0, 0, 0) != -1 ||
        errno != EINVAL) {
        return 2;
    }
    const auto legacy = run_clone_vm_case(false);
    if (legacy) {
        return 100 + legacy;
    }
    const auto cloned = run_clone_vm_case(true);
    if (cloned) {
        return 200 + cloned;
    }
    const auto vforked = run_clone_vm_vfork_case();
    if (vforked) {
        return 300 + vforked;
    }
    return 0;
}

constexpr uint32_t MINIOS_LAB_FS_CLONE_SIGHAND_STAGE_EMPTY = 0;
constexpr uint32_t MINIOS_LAB_FS_CLONE_SIGHAND_STAGE_INSTALLED = 1;
constexpr uint32_t MINIOS_LAB_FS_CLONE_SIGHAND_STAGE_PARENT_IGNORED = 2;
constexpr uint32_t MINIOS_LAB_FS_CLONE_SIGHAND_STAGE_VERIFIED = 3;
constexpr uint32_t MINIOS_LAB_FS_CLONE_SIGHAND_WAIT_ATTEMPTS = 1000000U;
constexpr int32_t MINIOS_LAB_FS_CLONE_SIGHAND_STATUS_FD = 61;
constexpr char MINIOS_LAB_FS_CLONE_SIGHAND_OK_BYTE = 'S';

struct LabCloneSighandShared {
    volatile uint32_t stage = MINIOS_LAB_FS_CLONE_SIGHAND_STAGE_EMPTY;
    volatile int32_t parent_pid = 0;
    int32_t status_fd = -1;
};

void lab_clone_sighand_handler(int32_t) {}

int32_t lab_clone_sighand_child_entry(void* raw) {
    auto& shared = *static_cast<LabCloneSighandShared*>(raw);
    if (getpid() == shared.parent_pid) {
        _exit(1);
    }
    struct sigaction install{};
    install.sa_handler = lab_clone_sighand_handler;
    sigemptyset(&install.sa_mask);
    if (sigaction(SIGUSR1, &install, nullptr) != 0) {
        _exit(2);
    }
    struct sigaction current{};
    if (sigaction(SIGUSR1, nullptr, &current) != 0) {
        _exit(3);
    }
    if (current.sa_handler != lab_clone_sighand_handler) {
        _exit(4);
    }
    __atomic_store_n(&shared.stage, MINIOS_LAB_FS_CLONE_SIGHAND_STAGE_INSTALLED, __ATOMIC_RELEASE);
    uint32_t attempts = 0;
    while (__atomic_load_n(&shared.stage, __ATOMIC_ACQUIRE) != MINIOS_LAB_FS_CLONE_SIGHAND_STAGE_PARENT_IGNORED &&
           attempts < MINIOS_LAB_FS_CLONE_SIGHAND_WAIT_ATTEMPTS) {
        ++attempts;
        sched_yield();
    }
    if (attempts >= MINIOS_LAB_FS_CLONE_SIGHAND_WAIT_ATTEMPTS) {
        _exit(5);
    }
    current = {};
    if (sigaction(SIGUSR1, nullptr, &current) != 0) {
        _exit(6);
    }
    if (current.sa_handler != SIG_IGN) {
        _exit(7);
    }
    __atomic_store_n(&shared.stage, MINIOS_LAB_FS_CLONE_SIGHAND_STAGE_VERIFIED, __ATOMIC_RELEASE);
    _exit(0);
}

int32_t run_clone_sighand_case(bool use_clone3) {
    auto* const shared_map =
        mmap(nullptr, MINIOS_LAB_FS_CLONE_VM_MAP_BYTES, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    auto* const stack_map =
        mmap(nullptr, MINIOS_LAB_FS_CLONE_VM_STACK_BYTES, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (shared_map == MAP_FAILED || stack_map == MAP_FAILED) {
        if (shared_map != MAP_FAILED) {
            munmap(shared_map, MINIOS_LAB_FS_CLONE_VM_MAP_BYTES);
        }
        if (stack_map != MAP_FAILED) {
            munmap(stack_map, MINIOS_LAB_FS_CLONE_VM_STACK_BYTES);
        }
        return 1;
    }
    auto& shared = *static_cast<LabCloneSighandShared*>(shared_map);
    shared = {};
    shared.parent_pid = static_cast<int32_t>(getpid());
    struct sigaction saved{};
    if (sigaction(SIGUSR1, nullptr, &saved) != 0) {
        munmap(shared_map, MINIOS_LAB_FS_CLONE_VM_MAP_BYTES);
        munmap(stack_map, MINIOS_LAB_FS_CLONE_VM_STACK_BYTES);
        return 2;
    }
    struct sigaction initial{};
    initial.sa_handler = SIG_DFL;
    sigemptyset(&initial.sa_mask);
    if (sigaction(SIGUSR1, &initial, nullptr) != 0) {
        munmap(shared_map, MINIOS_LAB_FS_CLONE_VM_MAP_BYTES);
        munmap(stack_map, MINIOS_LAB_FS_CLONE_VM_STACK_BYTES);
        return 2;
    }
    const auto restore = [&]() {
        (void)sigaction(SIGUSR1, &saved, nullptr);
        munmap(shared_map, MINIOS_LAB_FS_CLONE_VM_MAP_BYTES);
        munmap(stack_map, MINIOS_LAB_FS_CLONE_VM_STACK_BYTES);
    };
    long child = -1;
    if (use_clone3) {
        LabCloneArgs args{};
        args.flags = MINIOS_LAB_FS_USERNS_CLONE3_CLONE_VM | MINIOS_LAB_FS_USERNS_CLONE3_CLONE_SIGHAND;
        args.exit_signal = MINIOS_LAB_FS_USERNS_SIGCHLD_FLAG;
        args.stack = static_cast<uint64_t>(reinterpret_cast<uintptr_t>(stack_map));
        args.stack_size = MINIOS_LAB_FS_CLONE_VM_STACK_BYTES;
        child = lab_riscv_clone_vm_clone3(&args, sizeof(args), lab_clone_sighand_child_entry, &shared);
    } else {
        const auto stack_top =
            reinterpret_cast<void*>(reinterpret_cast<uintptr_t>(stack_map) + MINIOS_LAB_FS_CLONE_VM_STACK_BYTES);
        child = lab_riscv_clone_vm_legacy(static_cast<unsigned long>(MINIOS_LAB_FS_USERNS_SIGCHLD_FLAG |
                                                                     MINIOS_LAB_FS_USERNS_CLONE3_CLONE_VM |
                                                                     MINIOS_LAB_FS_USERNS_CLONE3_CLONE_SIGHAND),
                                          stack_top, lab_clone_sighand_child_entry, &shared);
    }
    if (child < 0) {
        restore();
        return 3;
    }
    uint32_t attempts = 0;
    while (__atomic_load_n(&shared.stage, __ATOMIC_ACQUIRE) != MINIOS_LAB_FS_CLONE_SIGHAND_STAGE_INSTALLED &&
           attempts < MINIOS_LAB_FS_CLONE_SIGHAND_WAIT_ATTEMPTS) {
        ++attempts;
        sched_yield();
    }
    if (attempts >= MINIOS_LAB_FS_CLONE_SIGHAND_WAIT_ATTEMPTS) {
        kill(static_cast<pid_t>(child), SIGKILL);
        int32_t status = 0;
        (void)waitpid(static_cast<pid_t>(child), &status, 0);
        restore();
        return 4;
    }
    struct sigaction observed{};
    if (sigaction(SIGUSR1, nullptr, &observed) != 0) {
        kill(static_cast<pid_t>(child), SIGKILL);
        int32_t status = 0;
        (void)waitpid(static_cast<pid_t>(child), &status, 0);
        restore();
        return 5;
    }
    if (observed.sa_handler != lab_clone_sighand_handler) {
        kill(static_cast<pid_t>(child), SIGKILL);
        int32_t status = 0;
        (void)waitpid(static_cast<pid_t>(child), &status, 0);
        restore();
        return 5;
    }
    struct sigaction ignore{};
    ignore.sa_handler = SIG_IGN;
    sigemptyset(&ignore.sa_mask);
    if (sigaction(SIGUSR1, &ignore, nullptr) != 0) {
        kill(static_cast<pid_t>(child), SIGKILL);
        int32_t status = 0;
        (void)waitpid(static_cast<pid_t>(child), &status, 0);
        restore();
        return 6;
    }
    __atomic_store_n(&shared.stage, MINIOS_LAB_FS_CLONE_SIGHAND_STAGE_PARENT_IGNORED, __ATOMIC_RELEASE);
    attempts = 0;
    while (__atomic_load_n(&shared.stage, __ATOMIC_ACQUIRE) != MINIOS_LAB_FS_CLONE_SIGHAND_STAGE_VERIFIED &&
           attempts < MINIOS_LAB_FS_CLONE_SIGHAND_WAIT_ATTEMPTS) {
        ++attempts;
        sched_yield();
    }
    int32_t status = 0;
    const auto reaped = waitpid(static_cast<pid_t>(child), &status, 0);
    restore();
    if (attempts >= MINIOS_LAB_FS_CLONE_SIGHAND_WAIT_ATTEMPTS) {
        return 7;
    }
    if (reaped != static_cast<pid_t>(child)) {
        return 8;
    }
    if (!WIFEXITED(status) || WEXITSTATUS(status) != 0) {
        return 8;
    }
    return 0;
}

int32_t lab_clone_sighand_exec_child_entry(void* raw) {
    auto* const shared = static_cast<LabCloneSighandShared*>(raw);
    if (shared->status_fd < 0) {
        _exit(1);
    }
    if (dup2(shared->status_fd, MINIOS_LAB_FS_CLONE_SIGHAND_STATUS_FD) != MINIOS_LAB_FS_CLONE_SIGHAND_STATUS_FD) {
        _exit(2);
    }
    if (shared->status_fd != MINIOS_LAB_FS_CLONE_SIGHAND_STATUS_FD) {
        close(shared->status_fd);
    }
    char path[] = "/musl";
    char command[] = "sigstate";
    char argument[] = "61";
    char* args[] = {path, command, argument, nullptr};
    char* env[] = {nullptr};
    execve(path, args, env);
    _exit(3);
}

int32_t run_clone_sighand_exec_case() {
    auto* const shared_map =
        mmap(nullptr, MINIOS_LAB_FS_CLONE_VM_MAP_BYTES, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    auto* const stack_map =
        mmap(nullptr, MINIOS_LAB_FS_CLONE_VM_STACK_BYTES, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (shared_map == MAP_FAILED || stack_map == MAP_FAILED) {
        if (shared_map != MAP_FAILED) {
            munmap(shared_map, MINIOS_LAB_FS_CLONE_VM_MAP_BYTES);
        }
        if (stack_map != MAP_FAILED) {
            munmap(stack_map, MINIOS_LAB_FS_CLONE_VM_STACK_BYTES);
        }
        return 1;
    }
    int32_t pipe_fds[2]{};
    if (pipe(pipe_fds) != 0) {
        munmap(shared_map, MINIOS_LAB_FS_CLONE_VM_MAP_BYTES);
        munmap(stack_map, MINIOS_LAB_FS_CLONE_VM_STACK_BYTES);
        return 2;
    }
    struct sigaction saved_usr1{};
    struct sigaction saved_usr2{};
    if (sigaction(SIGUSR1, nullptr, &saved_usr1) != 0) {
        close(pipe_fds[0]);
        close(pipe_fds[1]);
        munmap(shared_map, MINIOS_LAB_FS_CLONE_VM_MAP_BYTES);
        munmap(stack_map, MINIOS_LAB_FS_CLONE_VM_STACK_BYTES);
        return 3;
    }
    if (sigaction(SIGUSR2, nullptr, &saved_usr2) != 0) {
        close(pipe_fds[0]);
        close(pipe_fds[1]);
        munmap(shared_map, MINIOS_LAB_FS_CLONE_VM_MAP_BYTES);
        munmap(stack_map, MINIOS_LAB_FS_CLONE_VM_STACK_BYTES);
        return 3;
    }
    struct sigaction caught{};
    caught.sa_handler = lab_clone_sighand_handler;
    sigemptyset(&caught.sa_mask);
    struct sigaction ignore{};
    ignore.sa_handler = SIG_IGN;
    sigemptyset(&ignore.sa_mask);
    if (sigaction(SIGUSR1, &caught, nullptr) != 0 || sigaction(SIGUSR2, &ignore, nullptr) != 0) {
        close(pipe_fds[0]);
        close(pipe_fds[1]);
        munmap(shared_map, MINIOS_LAB_FS_CLONE_VM_MAP_BYTES);
        munmap(stack_map, MINIOS_LAB_FS_CLONE_VM_STACK_BYTES);
        return 4;
    }
    auto* const shared = static_cast<LabCloneSighandShared*>(shared_map);
    *shared = {};
    shared->parent_pid = static_cast<int32_t>(getpid());
    shared->status_fd = pipe_fds[1];
    const auto stack_top =
        reinterpret_cast<void*>(reinterpret_cast<uintptr_t>(stack_map) + MINIOS_LAB_FS_CLONE_VM_STACK_BYTES);
    const auto child = lab_riscv_clone_vm_legacy(static_cast<unsigned long>(MINIOS_LAB_FS_USERNS_SIGCHLD_FLAG |
                                                                            MINIOS_LAB_FS_USERNS_CLONE3_CLONE_VM |
                                                                            MINIOS_LAB_FS_USERNS_CLONE3_CLONE_SIGHAND),
                                                 stack_top, lab_clone_sighand_exec_child_entry, shared);
    close(pipe_fds[1]);
    if (child < 0) {
        close(pipe_fds[0]);
        (void)sigaction(SIGUSR1, &saved_usr1, nullptr);
        (void)sigaction(SIGUSR2, &saved_usr2, nullptr);
        munmap(shared_map, MINIOS_LAB_FS_CLONE_VM_MAP_BYTES);
        munmap(stack_map, MINIOS_LAB_FS_CLONE_VM_STACK_BYTES);
        return 5;
    }
    char reported = 0;
    const auto read_result = read(pipe_fds[0], &reported, 1);
    close(pipe_fds[0]);
    int32_t status = 0;
    const auto reaped = waitpid(static_cast<pid_t>(child), &status, 0);
    struct sigaction observed_usr1{};
    struct sigaction observed_usr2{};
    const auto read_usr1 = sigaction(SIGUSR1, nullptr, &observed_usr1);
    const auto read_usr2 = sigaction(SIGUSR2, nullptr, &observed_usr2);
    (void)sigaction(SIGUSR1, &saved_usr1, nullptr);
    (void)sigaction(SIGUSR2, &saved_usr2, nullptr);
    munmap(shared_map, MINIOS_LAB_FS_CLONE_VM_MAP_BYTES);
    munmap(stack_map, MINIOS_LAB_FS_CLONE_VM_STACK_BYTES);
    if (read_result != 1 || reported != MINIOS_LAB_FS_CLONE_SIGHAND_OK_BYTE) {
        return 6;
    }
    if (reaped != static_cast<pid_t>(child)) {
        return 7;
    }
    if (!WIFEXITED(status) || WEXITSTATUS(status) != 0) {
        return 7;
    }
    if (read_usr1 != 0 || observed_usr1.sa_handler != lab_clone_sighand_handler) {
        return 8;
    }
    if (read_usr2 != 0 || observed_usr2.sa_handler != SIG_IGN) {
        return 8;
    }
    return 0;
}

int32_t lab_clone_clear_sighand_child_entry(void* raw) {
    auto& shared = *static_cast<LabCloneSighandShared*>(raw);
    if (getpid() == shared.parent_pid) {
        _exit(1);
    }
    struct sigaction caught{};
    struct sigaction ignored{};
    if (sigaction(SIGUSR1, nullptr, &caught) != 0) {
        _exit(2);
    }
    if (sigaction(SIGUSR2, nullptr, &ignored) != 0) {
        _exit(3);
    }
    if (caught.sa_handler != SIG_DFL) {
        _exit(4);
    }
    if (ignored.sa_handler != SIG_IGN) {
        _exit(5);
    }
    _exit(0);
}

int32_t run_clone_clear_sighand_case() {
    auto* const stack_map =
        mmap(nullptr, MINIOS_LAB_FS_CLONE_VM_STACK_BYTES, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (stack_map == MAP_FAILED) {
        return 1;
    }
    struct sigaction saved_usr1{};
    struct sigaction saved_usr2{};
    if (sigaction(SIGUSR1, nullptr, &saved_usr1) != 0) {
        munmap(stack_map, MINIOS_LAB_FS_CLONE_VM_STACK_BYTES);
        return 2;
    }
    if (sigaction(SIGUSR2, nullptr, &saved_usr2) != 0) {
        munmap(stack_map, MINIOS_LAB_FS_CLONE_VM_STACK_BYTES);
        return 2;
    }
    struct sigaction caught{};
    caught.sa_handler = lab_clone_sighand_handler;
    sigemptyset(&caught.sa_mask);
    struct sigaction ignore{};
    ignore.sa_handler = SIG_IGN;
    sigemptyset(&ignore.sa_mask);
    if (sigaction(SIGUSR1, &caught, nullptr) != 0) {
        munmap(stack_map, MINIOS_LAB_FS_CLONE_VM_STACK_BYTES);
        return 3;
    }
    if (sigaction(SIGUSR2, &ignore, nullptr) != 0) {
        munmap(stack_map, MINIOS_LAB_FS_CLONE_VM_STACK_BYTES);
        return 3;
    }
    LabCloneSighandShared shared{};
    shared.parent_pid = static_cast<int32_t>(getpid());
    LabCloneArgs args{};
    args.flags = MINIOS_LAB_FS_USERNS_CLONE3_CLONE_VM | MINIOS_LAB_FS_USERNS_CLONE3_CLONE_CLEAR_SIGHAND;
    args.exit_signal = MINIOS_LAB_FS_USERNS_SIGCHLD_FLAG;
    args.stack = static_cast<uint64_t>(reinterpret_cast<uintptr_t>(stack_map));
    args.stack_size = MINIOS_LAB_FS_CLONE_VM_STACK_BYTES;
    const auto child = lab_riscv_clone_vm_clone3(&args, sizeof(args), lab_clone_clear_sighand_child_entry, &shared);
    if (child < 0) {
        (void)sigaction(SIGUSR1, &saved_usr1, nullptr);
        (void)sigaction(SIGUSR2, &saved_usr2, nullptr);
        munmap(stack_map, MINIOS_LAB_FS_CLONE_VM_STACK_BYTES);
        return 4;
    }
    int32_t status = 0;
    const auto reaped = waitpid(static_cast<pid_t>(child), &status, 0);
    struct sigaction observed_usr1{};
    struct sigaction observed_usr2{};
    const auto read_usr1 = sigaction(SIGUSR1, nullptr, &observed_usr1);
    const auto read_usr2 = sigaction(SIGUSR2, nullptr, &observed_usr2);
    (void)sigaction(SIGUSR1, &saved_usr1, nullptr);
    (void)sigaction(SIGUSR2, &saved_usr2, nullptr);
    munmap(stack_map, MINIOS_LAB_FS_CLONE_VM_STACK_BYTES);
    if (reaped != static_cast<pid_t>(child)) {
        return 5;
    }
    if (!WIFEXITED(status) || WEXITSTATUS(status) != 0) {
        return 5;
    }
    if (read_usr1 != 0 || observed_usr1.sa_handler != lab_clone_sighand_handler) {
        return 6;
    }
    if (read_usr2 != 0 || observed_usr2.sa_handler != SIG_IGN) {
        return 6;
    }
    return 0;
}

int32_t run_clone_sighand_checks() {
    LabCloneArgs invalid{};
    invalid.flags = MINIOS_LAB_FS_USERNS_CLONE3_CLONE_SIGHAND;
    invalid.exit_signal = MINIOS_LAB_FS_USERNS_SIGCHLD_FLAG;
    if (syscall(SYS_clone3, &invalid, sizeof(invalid)) != -1 || errno != EINVAL) {
        return 1;
    }
    const auto legacy = run_clone_sighand_case(false);
    if (legacy) {
        return 100 + legacy;
    }
    const auto cloned = run_clone_sighand_case(true);
    if (cloned) {
        return 200 + cloned;
    }
    const auto executed = run_clone_sighand_exec_case();
    if (executed) {
        return 300 + executed;
    }
    LabCloneArgs clear_conflict{};
    clear_conflict.flags = MINIOS_LAB_FS_USERNS_CLONE3_CLONE_VM | MINIOS_LAB_FS_USERNS_CLONE3_CLONE_SIGHAND |
                           MINIOS_LAB_FS_USERNS_CLONE3_CLONE_CLEAR_SIGHAND;
    clear_conflict.exit_signal = MINIOS_LAB_FS_USERNS_SIGCHLD_FLAG;
    if (syscall(SYS_clone3, &clear_conflict, sizeof(clear_conflict)) != -1 || errno != EINVAL) {
        return 401;
    }
    const auto cleared = run_clone_clear_sighand_case();
    if (cleared) {
        return 500 + cleared;
    }
    const long legacy_io = syscall(SYS_clone, static_cast<long>(SIGCHLD | MINIOS_LAB_FS_USERNS_CLONE_IO), 0, 0, 0, 0);
    if (legacy_io < 0) {
        return 601;
    }
    if (!legacy_io) {
        _exit(0);
    }
    int32_t io_status = 0;
    if (waitpid(static_cast<pid_t>(legacy_io), &io_status, 0) != static_cast<pid_t>(legacy_io)) {
        return 602;
    }
    if (!WIFEXITED(io_status) || WEXITSTATUS(io_status) != 0) {
        return 603;
    }
    LabCloneArgs io_args{};
    io_args.flags = MINIOS_LAB_FS_USERNS_CLONE_IO;
    io_args.exit_signal = SIGCHLD;
    const long cloned_io = syscall(SYS_clone3, &io_args, sizeof(io_args));
    if (cloned_io < 0) {
        return 604;
    }
    if (!cloned_io) {
        _exit(0);
    }
    if (waitpid(static_cast<pid_t>(cloned_io), &io_status, 0) != static_cast<pid_t>(cloned_io)) {
        return 605;
    }
    if (!WIFEXITED(io_status) || WEXITSTATUS(io_status) != 0) {
        return 606;
    }
    return 0;
}

constexpr int32_t MINIOS_LAB_FS_CLONE_FILES_CHILD_FD = 60;

int32_t run_clone_files_case(bool use_clone3) {
    int32_t ack_pipe[2]{};
    int32_t go_pipe[2]{};
    if (pipe(ack_pipe) != 0 || pipe(go_pipe) != 0) {
        return 1;
    }
    long child = -1;
    if (use_clone3) {
        LabCloneArgs args{};
        args.flags = MINIOS_LAB_FS_USERNS_CLONE3_CLONE_FILES;
        args.exit_signal = SIGCHLD;
        child = syscall(SYS_clone3, &args, sizeof(args));
    } else {
        child = syscall(SYS_clone, static_cast<long>(SIGCHLD | MINIOS_LAB_FS_USERNS_CLONE3_CLONE_FILES), 0, 0, 0, 0);
    }
    if (child < 0) {
        close(ack_pipe[0]);
        close(ack_pipe[1]);
        close(go_pipe[0]);
        close(go_pipe[1]);
        return 3;
    }
    if (!child) {
        const char ack = 'A';
        if (write(ack_pipe[1], &ack, sizeof(ack)) != static_cast<ssize_t>(sizeof(ack))) {
            _exit(1);
        }
        char proceed = 0;
        if (read(go_pipe[0], &proceed, sizeof(proceed)) != static_cast<ssize_t>(sizeof(proceed)) || proceed != 'G') {
            _exit(2);
        }
        close(go_pipe[0]);
        const auto opened = open("/dev/null", O_RDONLY);
        if (opened < 0) {
            _exit(3);
        }
        if (dup2(opened, MINIOS_LAB_FS_CLONE_FILES_CHILD_FD) != MINIOS_LAB_FS_CLONE_FILES_CHILD_FD) {
            _exit(4);
        }
        if (opened != MINIOS_LAB_FS_CLONE_FILES_CHILD_FD) {
            close(opened);
        }
        _exit(0);
    }
    char received = 0;
    if (read(ack_pipe[0], &received, sizeof(received)) != static_cast<ssize_t>(sizeof(received)) || received != 'A') {
        kill(static_cast<pid_t>(child), SIGKILL);
        int32_t status = 0;
        (void)waitpid(static_cast<pid_t>(child), &status, 0);
        close(ack_pipe[0]);
        close(ack_pipe[1]);
        close(go_pipe[0]);
        close(go_pipe[1]);
        return 4;
    }
    const char proceed = 'G';
    if (write(go_pipe[1], &proceed, sizeof(proceed)) != static_cast<ssize_t>(sizeof(proceed))) {
        kill(static_cast<pid_t>(child), SIGKILL);
        int32_t status = 0;
        (void)waitpid(static_cast<pid_t>(child), &status, 0);
        close(ack_pipe[0]);
        close(ack_pipe[1]);
        close(go_pipe[0]);
        close(go_pipe[1]);
        return 5;
    }
    int32_t status = 0;
    const auto reaped = waitpid(static_cast<pid_t>(child), &status, 0);
    if (reaped != static_cast<pid_t>(child) || !WIFEXITED(status)) {
        close(ack_pipe[0]);
        close(ack_pipe[1]);
        close(go_pipe[0]);
        close(go_pipe[1]);
        return 6;
    }
    if (WEXITSTATUS(status) != 0) {
        close(ack_pipe[0]);
        close(ack_pipe[1]);
        close(go_pipe[0]);
        close(go_pipe[1]);
        return 6;
    }
    errno = 0;
    if (fcntl(go_pipe[0], F_GETFD) != -1 || errno != EBADF) {
        close(ack_pipe[0]);
        close(ack_pipe[1]);
        close(go_pipe[0]);
        close(go_pipe[1]);
        return 7;
    }
    const auto child_fd = fcntl(MINIOS_LAB_FS_CLONE_FILES_CHILD_FD, F_GETFD);
    if (child_fd < 0) {
        close(ack_pipe[0]);
        close(ack_pipe[1]);
        close(go_pipe[1]);
        return 8;
    }
    close(MINIOS_LAB_FS_CLONE_FILES_CHILD_FD);
    close(ack_pipe[0]);
    close(ack_pipe[1]);
    close(go_pipe[1]);
    return 0;
}

int32_t run_clone_files_exec_case() {
    int32_t pipe_fds[2]{};
    if (pipe(pipe_fds) != 0) {
        return 1;
    }
    if (fcntl(pipe_fds[0], F_SETFD, FD_CLOEXEC) != 0) {
        close(pipe_fds[0]);
        close(pipe_fds[1]);
        return 2;
    }
    const auto child =
        syscall(SYS_clone, static_cast<long>(SIGCHLD | MINIOS_LAB_FS_USERNS_CLONE3_CLONE_FILES), 0, 0, 0, 0);
    if (child < 0) {
        close(pipe_fds[0]);
        close(pipe_fds[1]);
        return 3;
    }
    if (!child) {
        char path[] = "/musl";
        char argument[] = "ptraceexec";
        char* args[] = {path, argument, nullptr};
        char* env[] = {nullptr};
        execve(path, args, env);
        _exit(7);
    }
    int32_t status = 0;
    const auto reaped = waitpid(static_cast<pid_t>(child), &status, 0);
    if (reaped != static_cast<pid_t>(child)) {
        close(pipe_fds[0]);
        close(pipe_fds[1]);
        return 4;
    }
    if (!WIFEXITED(status) || WEXITSTATUS(status) != 0) {
        close(pipe_fds[0]);
        close(pipe_fds[1]);
        return 4;
    }
    if (fcntl(pipe_fds[0], F_GETFD) < 0) {
        close(pipe_fds[0]);
        close(pipe_fds[1]);
        return 5;
    }
    const char token = 'X';
    char received = 0;
    if (write(pipe_fds[1], &token, 1) != 1) {
        close(pipe_fds[0]);
        close(pipe_fds[1]);
        return 6;
    }
    if (read(pipe_fds[0], &received, 1) != 1 || received != token) {
        close(pipe_fds[0]);
        close(pipe_fds[1]);
        return 6;
    }
    close(pipe_fds[0]);
    close(pipe_fds[1]);
    return 0;
}

int32_t run_clone_files_checks() {
    const auto legacy = run_clone_files_case(false);
    if (legacy) {
        return 100 + legacy;
    }
    const auto cloned = run_clone_files_case(true);
    if (cloned) {
        return 200 + cloned;
    }
    const auto executed = run_clone_files_exec_case();
    if (executed) {
        return 300 + executed;
    }
    return 0;
}

constexpr mode_t MINIOS_LAB_FS_CLONE_FS_PERMISSION_MASK = 0777;
constexpr mode_t MINIOS_LAB_FS_CLONE_FS_PARENT_UMASK = 0027;
constexpr mode_t MINIOS_LAB_FS_CLONE_FS_CHILD_UMASK = 0077;
constexpr mode_t MINIOS_LAB_FS_CLONE_FS_CREATE_MODE = 0666;
constexpr mode_t MINIOS_LAB_FS_CLONE_FS_CHILD_EXPECTED_MODE = 0640;
constexpr mode_t MINIOS_LAB_FS_CLONE_FS_PARENT_EXPECTED_MODE = 0600;
constexpr char MINIOS_LAB_FS_CLONE_FS_LEGACY_BASE[] = "/tmp/abi/clone-fs-legacy";
constexpr char MINIOS_LAB_FS_CLONE_FS_LEGACY_SUB[] = "/tmp/abi/clone-fs-legacy/sub";
constexpr char MINIOS_LAB_FS_CLONE_FS_LEGACY_CHILD[] = "/tmp/abi/clone-fs-legacy/child-file";
constexpr char MINIOS_LAB_FS_CLONE_FS_LEGACY_PARENT[] = "/tmp/abi/clone-fs-legacy/parent-file";
constexpr char MINIOS_LAB_FS_CLONE_FS_CLONE3_BASE[] = "/tmp/abi/clone-fs-clone3";
constexpr char MINIOS_LAB_FS_CLONE_FS_CLONE3_SUB[] = "/tmp/abi/clone-fs-clone3/sub";
constexpr char MINIOS_LAB_FS_CLONE_FS_CLONE3_CHILD[] = "/tmp/abi/clone-fs-clone3/child-file";
constexpr char MINIOS_LAB_FS_CLONE_FS_CLONE3_PARENT[] = "/tmp/abi/clone-fs-clone3/parent-file";
constexpr char MINIOS_LAB_FS_CLONE_FS_CHILD_NAME[] = "child-file";
constexpr char MINIOS_LAB_FS_CLONE_FS_SUB_NAME[] = "sub";

int32_t run_clone_fs_case(bool use_clone3, const char* base, const char* sub_path, const char* child_path,
                          const char* parent_path) {
    char original_cwd[256]{};
    if (!getcwd(original_cwd, sizeof(original_cwd))) {
        return 1;
    }
    const auto old_umask = umask(0);
    umask(MINIOS_LAB_FS_CLONE_FS_PARENT_UMASK);
    (void)unlink(child_path);
    (void)unlink(parent_path);
    (void)rmdir(sub_path);
    (void)rmdir(base);
    if (mkdir(base, 0755) != 0) {
        umask(old_umask);
        return 2;
    }
    if (mkdir(sub_path, 0755) != 0) {
        umask(old_umask);
        (void)rmdir(base);
        return 3;
    }
    if (chdir(base) != 0) {
        umask(old_umask);
        (void)rmdir(sub_path);
        (void)rmdir(base);
        return 4;
    }
    long child = -1;
    if (use_clone3) {
        LabCloneArgs args{};
        args.flags = MINIOS_LAB_FS_USERNS_CLONE3_CLONE_FS;
        args.exit_signal = SIGCHLD;
        child = syscall(SYS_clone3, &args, sizeof(args));
    } else {
        child = syscall(SYS_clone, static_cast<long>(SIGCHLD | MINIOS_LAB_FS_USERNS_CLONE3_CLONE_FS), 0, 0, 0, 0);
    }
    if (child < 0) {
        umask(old_umask);
        (void)chdir(original_cwd);
        (void)rmdir(sub_path);
        (void)rmdir(base);
        return 5;
    }
    if (!child) {
        const auto fd =
            open(MINIOS_LAB_FS_CLONE_FS_CHILD_NAME, O_CREAT | O_WRONLY | O_TRUNC, MINIOS_LAB_FS_CLONE_FS_CREATE_MODE);
        if (fd < 0) {
            _exit(1);
        }
        close(fd);
        if (chdir(MINIOS_LAB_FS_CLONE_FS_SUB_NAME) != 0) {
            _exit(2);
        }
        if (umask(MINIOS_LAB_FS_CLONE_FS_CHILD_UMASK) != MINIOS_LAB_FS_CLONE_FS_PARENT_UMASK) {
            _exit(3);
        }
        _exit(0);
    }
    int32_t status = 0;
    const auto reaped = waitpid(static_cast<pid_t>(child), &status, 0);
    if (reaped != static_cast<pid_t>(child)) {
        umask(old_umask);
        (void)chdir(original_cwd);
        return 6;
    }
    if (!WIFEXITED(status) || WEXITSTATUS(status) != 0) {
        umask(old_umask);
        (void)chdir(original_cwd);
        return 6;
    }
    char cwd[256]{};
    if (!getcwd(cwd, sizeof(cwd)) || strcmp(cwd, sub_path) != 0) {
        umask(old_umask);
        (void)chdir(original_cwd);
        return 7;
    }
    struct stat child_info{};
    if (stat(child_path, &child_info) != 0) {
        umask(old_umask);
        (void)chdir(original_cwd);
        return 8;
    }
    if ((child_info.st_mode & MINIOS_LAB_FS_CLONE_FS_PERMISSION_MASK) != MINIOS_LAB_FS_CLONE_FS_CHILD_EXPECTED_MODE) {
        umask(old_umask);
        (void)chdir(original_cwd);
        return 8;
    }
    if (umask(MINIOS_LAB_FS_CLONE_FS_CHILD_UMASK) != MINIOS_LAB_FS_CLONE_FS_CHILD_UMASK) {
        umask(old_umask);
        (void)chdir(original_cwd);
        return 9;
    }
    const auto parent_fd = open(parent_path, O_CREAT | O_WRONLY | O_TRUNC, MINIOS_LAB_FS_CLONE_FS_CREATE_MODE);
    if (parent_fd < 0) {
        umask(old_umask);
        (void)chdir(original_cwd);
        return 10;
    }
    close(parent_fd);
    umask(old_umask);
    if (chdir(original_cwd) != 0) {
        return 11;
    }
    struct stat parent_info{};
    if (stat(parent_path, &parent_info) != 0) {
        return 12;
    }
    if ((parent_info.st_mode & MINIOS_LAB_FS_CLONE_FS_PERMISSION_MASK) != MINIOS_LAB_FS_CLONE_FS_PARENT_EXPECTED_MODE) {
        return 12;
    }
    (void)unlink(child_path);
    (void)unlink(parent_path);
    (void)rmdir(sub_path);
    (void)rmdir(base);
    return 0;
}

int32_t run_clone_fs_checks() {
    const auto legacy = run_clone_fs_case(false, MINIOS_LAB_FS_CLONE_FS_LEGACY_BASE, MINIOS_LAB_FS_CLONE_FS_LEGACY_SUB,
                                          MINIOS_LAB_FS_CLONE_FS_LEGACY_CHILD, MINIOS_LAB_FS_CLONE_FS_LEGACY_PARENT);
    if (legacy) {
        return 100 + legacy;
    }
    const auto cloned = run_clone_fs_case(true, MINIOS_LAB_FS_CLONE_FS_CLONE3_BASE, MINIOS_LAB_FS_CLONE_FS_CLONE3_SUB,
                                          MINIOS_LAB_FS_CLONE_FS_CLONE3_CHILD, MINIOS_LAB_FS_CLONE_FS_CLONE3_PARENT);
    if (cloned) {
        return 200 + cloned;
    }
    errno = 0;
    const auto legacy_conflict =
        syscall(SYS_clone,
                static_cast<long>(SIGCHLD | MINIOS_LAB_FS_USERNS_CLONE3_CLONE_FS | MINIOS_LAB_FS_USERNS_NEWNS_FLAG), 0,
                0, 0, 0);
    if (legacy_conflict != -1 || errno != EINVAL) {
        return 301;
    }
    LabCloneArgs args{};
    args.flags = MINIOS_LAB_FS_USERNS_CLONE3_CLONE_FS | MINIOS_LAB_FS_USERNS_NEWUSER_FLAG;
    args.exit_signal = SIGCHLD;
    errno = 0;
    const auto clone3_conflict = syscall(SYS_clone3, &args, sizeof(args));
    if (clone3_conflict != -1 || errno != EINVAL) {
        return 302;
    }
    return 0;
}

int32_t run_clone_parent_case(bool legacy) {
    int32_t pid_pipe[2]{};
    int32_t ppid_pipe[2]{};
    if (pipe(pid_pipe) != 0 || pipe(ppid_pipe) != 0) {
        return 1;
    }
    const auto middle = fork();
    if (middle < 0) {
        close(pid_pipe[0]);
        close(pid_pipe[1]);
        close(ppid_pipe[0]);
        close(ppid_pipe[1]);
        return 2;
    }
    if (!middle) {
        close(pid_pipe[0]);
        close(ppid_pipe[0]);
        long grandchild = -1;
        if (legacy) {
            grandchild = syscall(SYS_clone, static_cast<long>(SIGCHLD | MINIOS_LAB_FS_CLONE_PARENT_FLAG), 0, 0, 0, 0);
        } else {
            LabCloneArgs args{};
            args.flags = MINIOS_LAB_FS_CLONE_PARENT_FLAG;
            args.exit_signal = 0;
            grandchild = syscall(SYS_clone3, &args, sizeof(args));
        }
        if (grandchild < 0) {
            _exit(1);
        }
        if (!grandchild) {
            const int32_t ppid = static_cast<int32_t>(getppid());
            if (write(ppid_pipe[1], &ppid, sizeof(ppid)) != static_cast<ssize_t>(sizeof(ppid))) {
                _exit(2);
            }
            _exit(42);
        }
        int32_t status = 0;
        errno = 0;
        if (waitpid(static_cast<pid_t>(grandchild), &status, WNOHANG) != -1 || errno != ECHILD) {
            _exit(3);
        }
        const int32_t grandchild_pid = static_cast<int32_t>(grandchild);
        if (write(pid_pipe[1], &grandchild_pid, sizeof(grandchild_pid)) !=
            static_cast<ssize_t>(sizeof(grandchild_pid))) {
            _exit(4);
        }
        _exit(0);
    }
    close(pid_pipe[1]);
    close(ppid_pipe[1]);
    int32_t grandchild_pid = 0;
    int32_t status = 0;
    if (!read_exact_fd(pid_pipe[0], &grandchild_pid, sizeof(grandchild_pid)) || grandchild_pid <= 0) {
        close(pid_pipe[0]);
        close(ppid_pipe[0]);
        kill(middle, SIGKILL);
        (void)waitpid(middle, &status, 0);
        return 3;
    }
    close(pid_pipe[0]);
    if (waitpid(middle, &status, 0) != middle) {
        close(ppid_pipe[0]);
        kill(static_cast<pid_t>(grandchild_pid), SIGKILL);
        (void)waitpid(static_cast<pid_t>(grandchild_pid), &status, 0);
        return 4;
    }
    if (!WIFEXITED(status) || WEXITSTATUS(status) != 0) {
        close(ppid_pipe[0]);
        kill(static_cast<pid_t>(grandchild_pid), SIGKILL);
        (void)waitpid(static_cast<pid_t>(grandchild_pid), &status, 0);
        return 5;
    }
    int32_t ppid = 0;
    if (!read_exact_fd(ppid_pipe[0], &ppid, sizeof(ppid))) {
        close(ppid_pipe[0]);
        kill(static_cast<pid_t>(grandchild_pid), SIGKILL);
        (void)waitpid(static_cast<pid_t>(grandchild_pid), &status, 0);
        return 6;
    }
    close(ppid_pipe[0]);
    if (ppid != static_cast<int32_t>(getpid())) {
        kill(static_cast<pid_t>(grandchild_pid), SIGKILL);
        (void)waitpid(static_cast<pid_t>(grandchild_pid), &status, 0);
        return 7;
    }
    if (waitpid(static_cast<pid_t>(grandchild_pid), &status, 0) != static_cast<pid_t>(grandchild_pid)) {
        return 8;
    }
    if (!WIFEXITED(status) || WEXITSTATUS(status) != 42) {
        return 9;
    }
    return 0;
}

int32_t run_clone3_fork_flag_checks() {
    const auto clone3_result = run_clone_parent_case(false);
    if (clone3_result) {
        return clone3_result;
    }
    const auto legacy_result = run_clone_parent_case(true);
    if (legacy_result) {
        return 100 + legacy_result;
    }
    return 0;
}

int32_t run_clone3_time_namespace() {
    char root_time[64]{};
    char root_mnt[64]{};
    char root_uts[64]{};
    char root_hostname[65]{};
    if (!readlink_text("/proc/self/ns/time", root_time, sizeof(root_time))) {
        return 1;
    }
    if (!valid_time_ns_link(root_time)) {
        return 2;
    }
    if (!readlink_text("/proc/self/ns/mnt", root_mnt, sizeof(root_mnt))) {
        return 3;
    }
    if (!readlink_text("/proc/self/ns/uts", root_uts, sizeof(root_uts))) {
        return 3;
    }
    if (gethostname(root_hostname, sizeof(root_hostname)) != 0) {
        return 4;
    }
    LabCloneArgs args{};
    args.exit_signal = MINIOS_LAB_FS_USERNS_SIGCHLD_FLAG;
    if (syscall(SYS_clone3, &args, MINIOS_LAB_FS_USERNS_CLONE3_BAD_SIZE) != -1 || errno != EINVAL) {
        return 5;
    }
    args.flags = MINIOS_LAB_FS_USERNS_SIGCHLD_FLAG;
    if (syscall(SYS_clone3, &args, sizeof(args)) != -1 || errno != EINVAL) {
        return 6;
    }
    args.flags = 0;
    args.exit_signal = MINIOS_LAB_FS_USERNS_CLONE3_BAD_SIGNAL;
    if (syscall(SYS_clone3, &args, sizeof(args)) != -1 || errno != EINVAL) {
        return 7;
    }
    args.exit_signal = MINIOS_LAB_FS_USERNS_SIGCHLD_FLAG;
    if (syscall(SYS_clone3, nullptr, sizeof(args)) != -1 || errno != EFAULT) {
        return 8;
    }
    const auto plain = syscall(SYS_clone3, &args, sizeof(args));
    if (plain < 0) {
        return 9;
    }
    if (!plain) {
        _exit(MINIOS_LAB_FS_USERNS_CLONE3_FORK_CODE);
    }
    int32_t status = 0;
    if (waitpid(static_cast<pid_t>(plain), &status, 0) != static_cast<pid_t>(plain)) {
        return 10;
    }
    if (!WIFEXITED(status)) {
        return 11;
    }
    if (WEXITSTATUS(status) != MINIOS_LAB_FS_USERNS_CLONE3_FORK_CODE) {
        return 12;
    }
    args.flags = MINIOS_LAB_FS_USERNS_NEWTIME_FLAG;
    const auto basic = syscall(SYS_clone3, &args, sizeof(args));
    if (basic < 0) {
        return 13;
    }
    if (!basic) {
        _exit(clone3_time_plain_child());
    }
    const auto basic_result = wait_clone3_child(static_cast<pid_t>(basic), 100);
    if (basic_result != 0) {
        return basic_result;
    }
    char after_time[64]{};
    if (!readlink_text("/proc/self/ns/time", after_time, sizeof(after_time))) {
        return 14;
    }
    if (strcmp(after_time, root_time) != 0) {
        return 15;
    }
    args.flags = MINIOS_LAB_FS_USERNS_NEWTIME_FLAG | MINIOS_LAB_FS_USERNS_NEWNS_FLAG | MINIOS_LAB_FS_USERNS_NEWUTS_FLAG;
    const auto combined = syscall(SYS_clone3, &args, sizeof(args));
    if (combined < 0) {
        return 16;
    }
    if (!combined) {
        _exit(clone3_time_combined_child(root_time, root_mnt, root_uts));
    }
    const auto combined_result = wait_clone3_child(static_cast<pid_t>(combined), 200);
    if (combined_result != 0) {
        return combined_result;
    }
    char after_mnt[64]{};
    char after_uts[64]{};
    char after_hostname[65]{};
    if (!readlink_text("/proc/self/ns/mnt", after_mnt, sizeof(after_mnt))) {
        return 17;
    }
    if (!readlink_text("/proc/self/ns/uts", after_uts, sizeof(after_uts))) {
        return 17;
    }
    if (gethostname(after_hostname, sizeof(after_hostname)) != 0) {
        return 18;
    }
    if (strcmp(after_mnt, root_mnt) != 0) {
        return 19;
    }
    if (strcmp(after_uts, root_uts) != 0) {
        return 20;
    }
    if (strcmp(after_hostname, root_hostname) != 0) {
        return 21;
    }
    if (!readlink_text("/proc/self/ns/time", after_time, sizeof(after_time))) {
        return 22;
    }
    if (strcmp(after_time, root_time) != 0) {
        return 23;
    }
    const auto thread_result = run_clone3_thread_checks();
    if (thread_result != 0) {
        return 300 + thread_result;
    }
    const auto pidfd_result = run_clone3_pidfd_checks();
    if (pidfd_result != 0) {
        return 400 + pidfd_result;
    }
    const auto getfd_result = run_pidfd_getfd_checks();
    if (getfd_result != 0) {
        return 500 + getfd_result;
    }
    const auto multilevel_result = run_clone3_multilevel_set_tid_checks();
    if (multilevel_result != 0) {
        return 600 + multilevel_result;
    }
    const auto pidfd_extended_result = run_pidfd_extended_checks();
    if (pidfd_extended_result != 0) {
        return 700 + pidfd_extended_result;
    }
    const auto fork_flag_result = run_clone3_fork_flag_checks();
    if (fork_flag_result != 0) {
        return 800 + fork_flag_result;
    }
    const auto clone_vm_result = run_clone_vm_checks();
    if (clone_vm_result != 0) {
        return 900 + clone_vm_result;
    }
    const auto clone_files_result = run_clone_files_checks();
    if (clone_files_result != 0) {
        return 1000 + clone_files_result;
    }
    const auto clone_fs_result = run_clone_fs_checks();
    if (clone_fs_result != 0) {
        return 1100 + clone_fs_result;
    }
    const auto clone_sighand_result = run_clone_sighand_checks();
    if (clone_sighand_result != 0) {
        return 1200 + clone_sighand_result;
    }
    return 0;
}

bool cgroup_path_is_root() {
    char text[256]{};
    size_t length = 0;
    if (!read_status_text("/proc/self/cgroup", text, sizeof(text), length)) {
        return false;
    }
    return strcmp(text, "0::/\n") == 0;
}

bool cgroup_path_is_group(const char* group) {
    char expected[256]{};
    const auto group_length = strlen(group);
    if (group_length + 5 >= sizeof(expected)) {
        return false;
    }
    memcpy(expected, "0::/", 4);
    memcpy(expected + 4, group, group_length);
    expected[4 + group_length] = '\n';
    expected[5 + group_length] = '\0';
    char text[256]{};
    size_t length = 0;
    if (!read_status_text("/proc/self/cgroup", text, sizeof(text), length)) {
        return false;
    }
    return strcmp(text, expected) == 0;
}

bool cgroup_digit(char value) {
    return value >= '0' && value <= '9';
}

bool cgroup_procs_has_pid(const char* path, uint32_t pid) {
    char text[1024]{};
    size_t length = 0;
    if (!read_status_text(path, text, sizeof(text), length)) {
        return false;
    }
    const char* cursor = text;
    const char* const end = text + length;
    while (cursor < end) {
        while (cursor < end) {
            if (cgroup_digit(*cursor)) {
                break;
            }
            ++cursor;
        }
        if (cursor >= end) {
            break;
        }
        uint64_t value = 0;
        while (cursor < end) {
            if (!cgroup_digit(*cursor)) {
                break;
            }
            value = value * 10 + static_cast<uint64_t>(*cursor - '0');
            ++cursor;
        }
        if (value == pid) {
            return true;
        }
    }
    return false;
}

bool cgroup_file_contains(const char* path, const char* token) {
    char text[512]{};
    size_t length = 0;
    if (!read_status_text(path, text, sizeof(text), length)) {
        return false;
    }
    return strstr(text, token) != nullptr;
}

bool cgroup_file_matches(const char* path, const char* expected) {
    char text[64]{};
    size_t length = 0;
    if (!read_status_text(path, text, sizeof(text), length)) {
        return false;
    }
    return strcmp(text, expected) == 0;
}

bool cgroup_path_missing(const char* path) {
    struct stat info{};
    errno = 0;
    const auto result = stat(path, &info);
    if (result == 0) {
        return false;
    }
    return errno == ENOENT;
}

bool cgroup_wait_contains(const char* path, const char* token) {
    for (int attempt = 0; attempt < MINIOS_LAB_FS_CGROUP_FREEZE_WAIT_ATTEMPTS; ++attempt) {
        if (cgroup_file_contains(path, token)) {
            return true;
        }
        struct timespec delay{};
        delay.tv_nsec = MINIOS_LAB_FS_CGROUP_FREEZE_DELAY_NS;
        (void)nanosleep(&delay, nullptr);
    }
    return false;
}

bool cgroup_wait_pipe_byte(int fd) {
    char byte = 0;
    for (int attempt = 0; attempt < MINIOS_LAB_FS_CGROUP_FREEZE_WAIT_ATTEMPTS; ++attempt) {
        errno = 0;
        const auto result = read(fd, &byte, 1);
        if (result == 1) {
            return true;
        }
        if (result != -1) {
            return false;
        }
        if (errno != EAGAIN) {
            return false;
        }
        struct timespec delay{};
        delay.tv_nsec = MINIOS_LAB_FS_CGROUP_FREEZE_DELAY_NS;
        (void)nanosleep(&delay, nullptr);
    }
    return false;
}

bool cgroup_drain_pipe(int fd) {
    char byte = 0;
    for (;;) {
        errno = 0;
        const auto result = read(fd, &byte, 1);
        if (result == 1) {
            continue;
        }
        if (result != -1) {
            return false;
        }
        return errno == EAGAIN;
    }
}

bool write_pid_to_cgroup_file_errno(const char* path, uint32_t pid, int wanted_errno) {
    char buffer[32]{};
    char digits[16]{};
    size_t count = 0;
    uint32_t value = pid;
    if (!value) {
        digits[count++] = '0';
    } else {
        while (value && count < sizeof(digits)) {
            digits[count++] = static_cast<char>('0' + value % 10);
            value /= 10;
        }
    }
    size_t used = 0;
    while (count > 0) {
        buffer[used++] = digits[--count];
    }
    buffer[used++] = '\n';
    buffer[used] = '\0';
    return write_text_to_path_errno(path, buffer, wanted_errno);
}

bool write_pid_to_cgroup_file(const char* path, uint32_t pid) {
    char buffer[32]{};
    char digits[16]{};
    size_t count = 0;
    uint32_t value = pid;
    if (!value) {
        digits[count++] = '0';
    } else {
        while (value && count < sizeof(digits)) {
            digits[count++] = static_cast<char>('0' + value % 10);
            value /= 10;
        }
    }
    size_t used = 0;
    while (count > 0) {
        buffer[used++] = digits[--count];
    }
    buffer[used++] = '\n';
    buffer[used] = '\0';
    return write_text_to_path(path, buffer);
}

bool cgroup_read_u64_path(const char* path, uint64_t& value) {
    char text[64]{};
    size_t length = 0;
    if (!read_file_text(path, text, sizeof(text), length) || !length) {
        return false;
    }
    if (text[length - 1] == '\n') {
        --length;
    }
    return parse_u64_token(text, length, value);
}

bool cgroup_read_u64_fd(int fd, uint64_t& value) {
    if (lseek(fd, 0, SEEK_SET) != 0) {
        return false;
    }
    char text[64]{};
    const auto got = read(fd, text, sizeof(text) - 1);
    if (got <= 0) {
        return false;
    }
    auto length = static_cast<size_t>(got);
    if (length && text[length - 1] == '\n') {
        --length;
    }
    return parse_u64_token(text, length, value);
}

bool cgroup_write_reset_fd(int fd) {
    if (lseek(fd, 0, SEEK_SET) != 0) {
        return false;
    }
    constexpr char MINIOS_LAB_FS_CGROUP_PEAK_RESET_TEXT[] = "reset\n";
    const auto length = strlen(MINIOS_LAB_FS_CGROUP_PEAK_RESET_TEXT);
    return write(fd, MINIOS_LAB_FS_CGROUP_PEAK_RESET_TEXT, length) == static_cast<ssize_t>(length);
}

bool cgroup_send_peak_command(int command_fd, int ack_fd, char command) {
    if (!write_all_fd(command_fd, &command, 1)) {
        return false;
    }
    char ack = 0;
    if (!read_exact_fd(ack_fd, &ack, 1)) {
        return false;
    }
    return ack == command;
}

int32_t cgroup_memory_peak_helper_process(int command_fd, int ack_fd) {
    auto* const base = static_cast<uint8_t*>(
        mmap(nullptr, MINIOS_LAB_FS_CGROUP_PEAK_MAP_BYTES, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0));
    if (base == MAP_FAILED) {
        return 1;
    }
    auto* const base_volatile = static_cast<volatile uint8_t*>(base);
    for (size_t offset = 0; offset < MINIOS_LAB_FS_CGROUP_PEAK_MAP_BYTES;
         offset += MINIOS_LAB_FS_CGROUP_PEAK_PAGE_BYTES) {
        base_volatile[offset] = static_cast<uint8_t>(offset / MINIOS_LAB_FS_CGROUP_PEAK_PAGE_BYTES);
    }
    char signal = MINIOS_LAB_FS_CGROUP_PEAK_READY;
    if (!write_all_fd(ack_fd, &signal, 1)) {
        return 2;
    }
    void* extra = nullptr;
    for (;;) {
        char command = 0;
        if (!read_exact_fd(command_fd, &command, 1)) {
            return 3;
        }
        if (command == MINIOS_LAB_FS_CGROUP_PEAK_CMD_FREE) {
            if (munmap(base + MINIOS_LAB_FS_CGROUP_PEAK_KEEP_BYTES,
                       MINIOS_LAB_FS_CGROUP_PEAK_MAP_BYTES - MINIOS_LAB_FS_CGROUP_PEAK_KEEP_BYTES) != 0) {
                return 4;
            }
        } else if (command == MINIOS_LAB_FS_CGROUP_PEAK_CMD_GROW) {
            extra = mmap(nullptr, MINIOS_LAB_FS_CGROUP_PEAK_GROW_BYTES, PROT_READ | PROT_WRITE,
                         MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
            if (extra == MAP_FAILED) {
                return 5;
            }
            auto* const extra_volatile = static_cast<volatile uint8_t*>(extra);
            for (size_t offset = 0; offset < MINIOS_LAB_FS_CGROUP_PEAK_GROW_BYTES;
                 offset += MINIOS_LAB_FS_CGROUP_PEAK_PAGE_BYTES) {
                extra_volatile[offset] = static_cast<uint8_t>(offset / MINIOS_LAB_FS_CGROUP_PEAK_PAGE_BYTES);
            }
        } else if (command == MINIOS_LAB_FS_CGROUP_PEAK_CMD_SHRINK) {
            if (munmap(base, MINIOS_LAB_FS_CGROUP_PEAK_KEEP_BYTES) != 0) {
                return 6;
            }
            if (extra && munmap(extra, MINIOS_LAB_FS_CGROUP_PEAK_GROW_BYTES) != 0) {
                return 7;
            }
        } else if (command == MINIOS_LAB_FS_CGROUP_PEAK_CMD_EXIT) {
            return 0;
        } else {
            return 8;
        }
        if (!write_all_fd(ack_fd, &command, 1)) {
            return 9;
        }
    }
}

int32_t cgroup_memory_peak_parent_checks(int command_fd, int ack_fd) {
    char signal = 0;
    if (!read_exact_fd(ack_fd, &signal, 1) || signal != MINIOS_LAB_FS_CGROUP_PEAK_READY) {
        return 1;
    }
    if (!write_pid_to_cgroup_file(MINIOS_LAB_FS_CGROUP_ROOT_PROCS, static_cast<uint32_t>(getpid()))) {
        return 2;
    }
    if (!cgroup_path_is_root()) {
        return 3;
    }
    if (!cgroup_procs_has_pid(MINIOS_LAB_FS_CGROUP_ROOT_PROCS, static_cast<uint32_t>(getpid()))) {
        return 4;
    }
    uint64_t high = 0;
    uint64_t current = 0;
    if (!cgroup_read_u64_path(MINIOS_LAB_FS_CGROUP_CHILD_MEMORY_PEAK, high) || !high) {
        return 5;
    }
    if (!cgroup_read_u64_path(MINIOS_LAB_FS_CGROUP_CHILD_MEMORY_CURRENT, current)) {
        return 6;
    }
    if (current > high) {
        return 7;
    }
    if (!cgroup_send_peak_command(command_fd, ack_fd, MINIOS_LAB_FS_CGROUP_PEAK_CMD_FREE)) {
        return 8;
    }
    uint64_t low = 0;
    if (!cgroup_read_u64_path(MINIOS_LAB_FS_CGROUP_CHILD_MEMORY_CURRENT, low)) {
        return 9;
    }
    if (low >= high) {
        return 10;
    }
    if (high - low < MINIOS_LAB_FS_CGROUP_PEAK_MIN_DROP_BYTES) {
        return 11;
    }
    const auto peak_fd = open(MINIOS_LAB_FS_CGROUP_CHILD_MEMORY_PEAK, O_RDWR);
    if (peak_fd < 0) {
        return 12;
    }
    uint64_t fd_initial = 0;
    if (!cgroup_read_u64_fd(peak_fd, fd_initial)) {
        close(peak_fd);
        return 13;
    }
    if (fd_initial != high) {
        close(peak_fd);
        return 14;
    }
    if (!cgroup_write_reset_fd(peak_fd)) {
        close(peak_fd);
        return 15;
    }
    uint64_t reset_peak = 0;
    if (!cgroup_read_u64_fd(peak_fd, reset_peak)) {
        close(peak_fd);
        return 16;
    }
    if (reset_peak >= high) {
        close(peak_fd);
        return 17;
    }
    uint64_t fresh = 0;
    if (!cgroup_read_u64_path(MINIOS_LAB_FS_CGROUP_CHILD_MEMORY_PEAK, fresh)) {
        close(peak_fd);
        return 18;
    }
    if (fresh != high) {
        close(peak_fd);
        return 19;
    }
    if (!cgroup_send_peak_command(command_fd, ack_fd, MINIOS_LAB_FS_CGROUP_PEAK_CMD_GROW)) {
        close(peak_fd);
        return 20;
    }
    uint64_t grown = 0;
    if (!cgroup_read_u64_path(MINIOS_LAB_FS_CGROUP_CHILD_MEMORY_CURRENT, grown)) {
        close(peak_fd);
        return 21;
    }
    if (grown <= low || grown >= high) {
        close(peak_fd);
        return 22;
    }
    uint64_t tracked = 0;
    if (!cgroup_read_u64_fd(peak_fd, tracked)) {
        close(peak_fd);
        return 23;
    }
    if (tracked <= reset_peak || tracked >= high) {
        close(peak_fd);
        return 24;
    }
    if (!running_minios()) {
        close(peak_fd);
        return 0;
    }
    if (!cgroup_send_peak_command(command_fd, ack_fd, MINIOS_LAB_FS_CGROUP_PEAK_CMD_SHRINK)) {
        close(peak_fd);
        return 25;
    }
    uint64_t shrunk = 0;
    if (!cgroup_read_u64_path(MINIOS_LAB_FS_CGROUP_CHILD_MEMORY_CURRENT, shrunk)) {
        close(peak_fd);
        return 26;
    }
    if (shrunk >= tracked) {
        close(peak_fd);
        return 27;
    }
    const auto second_fd = open(MINIOS_LAB_FS_CGROUP_CHILD_MEMORY_PEAK, O_RDWR);
    if (second_fd < 0) {
        close(peak_fd);
        return 28;
    }
    if (!cgroup_write_reset_fd(second_fd)) {
        close(second_fd);
        close(peak_fd);
        return 29;
    }
    uint64_t second_peak = 0;
    if (!cgroup_read_u64_fd(second_fd, second_peak) || second_peak >= tracked) {
        close(second_fd);
        close(peak_fd);
        return 30;
    }
    uint64_t first_after_second = 0;
    if (!cgroup_read_u64_fd(peak_fd, first_after_second) || first_after_second < tracked) {
        close(second_fd);
        close(peak_fd);
        return 31;
    }
    uint64_t fresh_after = 0;
    if (!cgroup_read_u64_path(MINIOS_LAB_FS_CGROUP_CHILD_MEMORY_PEAK, fresh_after) || fresh_after != high) {
        close(second_fd);
        close(peak_fd);
        return 32;
    }
    close(second_fd);
    close(peak_fd);
    return 0;
}

int32_t cgroup_memory_peak_fd_checks() {
    int command_pipe[2]{};
    int ack_pipe[2]{};
    if (pipe(command_pipe) != 0) {
        return 1;
    }
    if (pipe(ack_pipe) != 0) {
        close(command_pipe[0]);
        close(command_pipe[1]);
        return 2;
    }
    const auto helper = fork();
    if (helper < 0) {
        close(command_pipe[0]);
        close(command_pipe[1]);
        close(ack_pipe[0]);
        close(ack_pipe[1]);
        return 3;
    }
    if (!helper) {
        close(command_pipe[1]);
        close(ack_pipe[0]);
        char command_text[16]{};
        char ack_text[16]{};
        if (!format_decimal(command_text, sizeof(command_text), static_cast<uint32_t>(command_pipe[0])) ||
            !format_decimal(ack_text, sizeof(ack_text), static_cast<uint32_t>(ack_pipe[1]))) {
            _exit(20);
        }
        const char* const args[] = {"/musl", "cgroup-peak-helper", command_text, ack_text, nullptr};
        const char* const env[] = {"PATH=/", nullptr};
        execve("/musl", const_cast<char* const*>(args), const_cast<char* const*>(env));
        _exit(21);
    }
    close(command_pipe[0]);
    close(ack_pipe[1]);
    auto result = cgroup_memory_peak_parent_checks(command_pipe[1], ack_pipe[0]);
    if (!result) {
        const char exit_command = MINIOS_LAB_FS_CGROUP_PEAK_CMD_EXIT;
        if (!write_all_fd(command_pipe[1], &exit_command, 1)) {
            result = 90;
        }
    }
    if (result) {
        kill(helper, SIGKILL);
    }
    int32_t status = 0;
    if (waitpid(helper, &status, 0) != helper) {
        if (!result) {
            result = 91;
        }
    } else if (!result) {
        if (!WIFEXITED(status) || WEXITSTATUS(status) != 0) {
            result = 92;
        }
    }
    close(command_pipe[1]);
    close(ack_pipe[0]);
    return result;
}

bool cgroup_read_error(const char* path, int wanted_errno) {
    const auto fd = open(path, O_RDONLY);
    if (fd < 0) {
        return errno == wanted_errno;
    }
    char byte = 0;
    errno = 0;
    const auto result = read(fd, &byte, 1);
    const auto observed = errno;
    close(fd);
    return result == -1 && observed == wanted_errno;
}

volatile int32_t g_lab_cgroup_thread_tid = 0;
volatile int32_t g_lab_cgroup_thread_stop = 0;

void* lab_cgroup_thread_worker(void*) {
    const auto tid = static_cast<int32_t>(syscall(SYS_gettid));
    __atomic_store_n(&g_lab_cgroup_thread_tid, tid, __ATOMIC_RELEASE);
    while (!__atomic_load_n(&g_lab_cgroup_thread_stop, __ATOMIC_ACQUIRE)) {
        sched_yield();
    }
    return nullptr;
}

volatile int32_t g_lab_cgroup_ns_worker_go = 0;
volatile int32_t g_lab_cgroup_ns_worker_done = 0;
volatile int32_t g_lab_cgroup_ns_worker_ok = 0;

void* lab_cgroup_ns_migration_worker(void*) {
    while (!__atomic_load_n(&g_lab_cgroup_ns_worker_go, __ATOMIC_ACQUIRE)) {
        sched_yield();
    }
    __atomic_store_n(&g_lab_cgroup_ns_worker_ok, cgroup_path_is_group("ns-migrate-b") ? 1 : 0, __ATOMIC_RELEASE);
    __atomic_store_n(&g_lab_cgroup_ns_worker_done, 1, __ATOMIC_RELEASE);
    return nullptr;
}

int32_t lab_cgroup_ns_migration_child(int ready_fd, int go_fd) {
    if (getpid() != 1) {
        return 1;
    }
    const char ready = 'R';
    if (write(ready_fd, &ready, 1) != 1) {
        return 2;
    }
    char command = 0;
    if (read(go_fd, &command, 1) != 1 || command != 'A') {
        return 3;
    }
    if (!cgroup_path_is_group("ns-migrate-a")) {
        return 4;
    }
    __atomic_store_n(&g_lab_cgroup_ns_worker_go, 0, __ATOMIC_RELEASE);
    __atomic_store_n(&g_lab_cgroup_ns_worker_done, 0, __ATOMIC_RELEASE);
    __atomic_store_n(&g_lab_cgroup_ns_worker_ok, 0, __ATOMIC_RELEASE);
    pthread_t worker{};
    if (pthread_create(&worker, nullptr, lab_cgroup_ns_migration_worker, nullptr) != 0) {
        return 5;
    }
    const char first_ready = 'A';
    if (write(ready_fd, &first_ready, 1) != 1) {
        (void)pthread_join(worker, nullptr);
        return 6;
    }
    if (read(go_fd, &command, 1) != 1 || command != 'B') {
        (void)pthread_join(worker, nullptr);
        return 7;
    }
    if (!cgroup_path_is_group("ns-migrate-b")) {
        (void)pthread_join(worker, nullptr);
        return 8;
    }
    __atomic_store_n(&g_lab_cgroup_ns_worker_go, 1, __ATOMIC_RELEASE);
    while (!__atomic_load_n(&g_lab_cgroup_ns_worker_done, __ATOMIC_ACQUIRE)) {
        sched_yield();
    }
    const auto worker_ok = __atomic_load_n(&g_lab_cgroup_ns_worker_ok, __ATOMIC_ACQUIRE);
    if (pthread_join(worker, nullptr) != 0) {
        return 9;
    }
    if (!worker_ok) {
        return 10;
    }
    char zero_buffer[] = "0\n";
    if (!write_text_to_path(MINIOS_LAB_FS_CGROUP_NS_MIGRATE_C_PROCS, zero_buffer)) {
        return 11;
    }
    if (!cgroup_path_is_group("ns-migrate-c")) {
        return 12;
    }
    const char done = 'C';
    if (write(ready_fd, &done, 1) != 1) {
        return 13;
    }
    return 0;
}

int32_t run_cgroup_pid_namespace_migration() {
    if (mkdir(MINIOS_LAB_FS_CGROUP_NS_MIGRATE_A, 0755) != 0) {
        return 1;
    }
    if (mkdir(MINIOS_LAB_FS_CGROUP_NS_MIGRATE_B, 0755) != 0) {
        return 2;
    }
    if (mkdir(MINIOS_LAB_FS_CGROUP_NS_MIGRATE_C, 0755) != 0) {
        return 2;
    }
    int ready[2]{};
    int go[2]{};
    if (pipe(ready) != 0 || pipe(go) != 0) {
        return 3;
    }
    const auto cloned = syscall(
        SYS_clone, static_cast<long>(MINIOS_LAB_FS_USERNS_NEWPID_FLAG | MINIOS_LAB_FS_USERNS_SIGCHLD_FLAG), 0, 0, 0, 0);
    if (cloned < 0) {
        close(ready[0]);
        close(ready[1]);
        close(go[0]);
        close(go[1]);
        return 4;
    }
    if (!cloned) {
        close(ready[0]);
        close(go[1]);
        _exit(lab_cgroup_ns_migration_child(ready[1], go[0]));
    }
    close(ready[1]);
    close(go[0]);
    char byte = 0;
    int32_t result = 0;
    if (read(ready[0], &byte, 1) != 1 || byte != 'R') {
        result = 5;
    }
    if (!result && !write_pid_to_cgroup_file(MINIOS_LAB_FS_CGROUP_NS_MIGRATE_A_PROCS, static_cast<uint32_t>(cloned))) {
        result = 6;
    }
    if (!result) {
        const char command = 'A';
        if (write(go[1], &command, 1) != 1) {
            result = 7;
        }
    }
    if (!result && read(ready[0], &byte, 1) != 1) {
        result = 8;
    }
    if (!result && byte != 'A') {
        result = 8;
    }
    if (!result) {
        if (!write_pid_to_cgroup_file(MINIOS_LAB_FS_CGROUP_NS_MIGRATE_B_PROCS, static_cast<uint32_t>(cloned))) {
            result = 9;
        }
    }
    if (!result) {
        const char command = 'B';
        if (write(go[1], &command, 1) != 1) {
            result = 10;
        }
    }
    if (!result && read(ready[0], &byte, 1) != 1) {
        result = 11;
    }
    if (!result && byte != 'C') {
        result = 12;
    }
    int32_t status = 0;
    const auto reaped = waitpid(static_cast<pid_t>(cloned), &status, 0);
    close(ready[0]);
    close(go[1]);
    if (!result && reaped != static_cast<pid_t>(cloned)) {
        result = 13;
    }
    if (!result && !WIFEXITED(status)) {
        result = 14;
    }
    if (!result && WEXITSTATUS(status) != 0) {
        result = 14;
    }
    (void)rmdir(MINIOS_LAB_FS_CGROUP_NS_MIGRATE_A);
    (void)rmdir(MINIOS_LAB_FS_CGROUP_NS_MIGRATE_B);
    (void)rmdir(MINIOS_LAB_FS_CGROUP_NS_MIGRATE_C);
    return result;
}

int32_t run_cgroup_threaded_mode() {
    if (!cgroup_path_missing(MINIOS_LAB_FS_CGROUP_ROOT_TYPE)) {
        return 1;
    }
    if (mkdir(MINIOS_LAB_FS_CGROUP_THREAD_ROOT, 0755) != 0) {
        return 2;
    }
    if (mkdir(MINIOS_LAB_FS_CGROUP_THREAD_CHILD, 0755) != 0) {
        return 3;
    }
    if (mkdir(MINIOS_LAB_FS_CGROUP_THREAD_OTHER, 0755) != 0) {
        return 3;
    }
    if (!cgroup_file_matches(MINIOS_LAB_FS_CGROUP_THREAD_ROOT_TYPE, MINIOS_LAB_FS_CGROUP_TYPE_DOMAIN)) {
        return 4;
    }
    if (!cgroup_file_matches(MINIOS_LAB_FS_CGROUP_THREAD_OTHER_TYPE, MINIOS_LAB_FS_CGROUP_TYPE_DOMAIN)) {
        return 4;
    }
    if (!write_pid_to_cgroup_file(MINIOS_LAB_FS_CGROUP_THREAD_ROOT_PROCS, static_cast<uint32_t>(getpid()))) {
        return 5;
    }
    if (!cgroup_path_is_group("thread-root")) {
        return 5;
    }
    if (!write_text_to_path_errno(MINIOS_LAB_FS_CGROUP_THREAD_OTHER_TYPE, "bogus\n", EINVAL)) {
        return 6;
    }
    if (!write_text_to_path(MINIOS_LAB_FS_CGROUP_THREAD_CHILD_TYPE, "threaded\n")) {
        return 70;
    }
    if (!cgroup_file_matches(MINIOS_LAB_FS_CGROUP_THREAD_CHILD_TYPE, MINIOS_LAB_FS_CGROUP_TYPE_THREADED)) {
        return 71;
    }
    if (!cgroup_file_matches(MINIOS_LAB_FS_CGROUP_THREAD_ROOT_TYPE, MINIOS_LAB_FS_CGROUP_TYPE_DOMAIN_THREADED)) {
        return 8;
    }
    if (mkdir(MINIOS_LAB_FS_CGROUP_THREAD_GRAND, 0755) != 0) {
        return 9;
    }
    if (mkdir(MINIOS_LAB_FS_CGROUP_THREAD_INVALID, 0755) != 0) {
        return 9;
    }
    if (!cgroup_file_matches(MINIOS_LAB_FS_CGROUP_THREAD_GRAND_TYPE, MINIOS_LAB_FS_CGROUP_TYPE_DOMAIN_INVALID)) {
        return 10;
    }
    if (!cgroup_file_matches(MINIOS_LAB_FS_CGROUP_THREAD_INVALID_TYPE, MINIOS_LAB_FS_CGROUP_TYPE_DOMAIN_INVALID)) {
        return 10;
    }
    if (!write_text_to_path(MINIOS_LAB_FS_CGROUP_THREAD_ROOT_SUBTREE_CONTROL, "+cpu +pids\n")) {
        return 11;
    }
    if (!cgroup_file_contains(MINIOS_LAB_FS_CGROUP_THREAD_CHILD_CONTROLLERS, "cpu")) {
        return 11;
    }
    if (!cgroup_file_contains(MINIOS_LAB_FS_CGROUP_THREAD_CHILD_CONTROLLERS, "pids")) {
        return 11;
    }
    if (cgroup_file_contains(MINIOS_LAB_FS_CGROUP_THREAD_CHILD_CONTROLLERS, "memory")) {
        return 11;
    }
    if (!cgroup_path_missing(MINIOS_LAB_FS_CGROUP_THREAD_CHILD_MEMORY_MAX)) {
        return 11;
    }
    if (!write_text_to_path_errno(MINIOS_LAB_FS_CGROUP_THREAD_ROOT_SUBTREE_CONTROL, "+memory\n", EOPNOTSUPP)) {
        return 12;
    }
    if (!write_text_to_path_errno(MINIOS_LAB_FS_CGROUP_THREAD_INVALID_SUBTREE_CONTROL, "+cpu\n", EOPNOTSUPP)) {
        return 13;
    }
    if (!write_pid_to_cgroup_file_errno(MINIOS_LAB_FS_CGROUP_THREAD_INVALID_PROCS, static_cast<uint32_t>(getpid()),
                                        EOPNOTSUPP)) {
        return 14;
    }
    if (!write_text_to_path(MINIOS_LAB_FS_CGROUP_THREAD_GRAND_TYPE, "threaded\n")) {
        return 15;
    }
    if (!cgroup_file_matches(MINIOS_LAB_FS_CGROUP_THREAD_GRAND_TYPE, MINIOS_LAB_FS_CGROUP_TYPE_THREADED)) {
        return 15;
    }
    __atomic_store_n(&g_lab_cgroup_thread_tid, 0, __ATOMIC_RELEASE);
    __atomic_store_n(&g_lab_cgroup_thread_stop, 0, __ATOMIC_RELEASE);
    pthread_t worker{};
    if (pthread_create(&worker, nullptr, lab_cgroup_thread_worker, nullptr) != 0) {
        return 16;
    }
    uint32_t attempts = 0;
    int32_t worker_tid = 0;
    while (attempts < MINIOS_LAB_FS_CGROUP_THREAD_START_ATTEMPTS) {
        worker_tid = __atomic_load_n(&g_lab_cgroup_thread_tid, __ATOMIC_ACQUIRE);
        if (worker_tid) {
            break;
        }
        ++attempts;
        sched_yield();
    }
    if (!worker_tid) {
        __atomic_store_n(&g_lab_cgroup_thread_stop, 1, __ATOMIC_RELEASE);
        (void)pthread_join(worker, nullptr);
        return 16;
    }
    const auto worker_pid = static_cast<uint32_t>(worker_tid);
    if (!cgroup_procs_has_pid(MINIOS_LAB_FS_CGROUP_THREAD_ROOT_THREADS, worker_pid)) {
        __atomic_store_n(&g_lab_cgroup_thread_stop, 1, __ATOMIC_RELEASE);
        (void)pthread_join(worker, nullptr);
        return 17;
    }
    if (!write_pid_to_cgroup_file(MINIOS_LAB_FS_CGROUP_THREAD_CHILD_THREADS, worker_pid)) {
        __atomic_store_n(&g_lab_cgroup_thread_stop, 1, __ATOMIC_RELEASE);
        (void)pthread_join(worker, nullptr);
        return 18;
    }
    if (!cgroup_procs_has_pid(MINIOS_LAB_FS_CGROUP_THREAD_CHILD_THREADS, worker_pid)) {
        __atomic_store_n(&g_lab_cgroup_thread_stop, 1, __ATOMIC_RELEASE);
        (void)pthread_join(worker, nullptr);
        return 18;
    }
    if (cgroup_procs_has_pid(MINIOS_LAB_FS_CGROUP_THREAD_ROOT_THREADS, worker_pid)) {
        __atomic_store_n(&g_lab_cgroup_thread_stop, 1, __ATOMIC_RELEASE);
        (void)pthread_join(worker, nullptr);
        return 18;
    }
    if (!cgroup_procs_has_pid(MINIOS_LAB_FS_CGROUP_THREAD_ROOT_PROCS, static_cast<uint32_t>(getpid()))) {
        __atomic_store_n(&g_lab_cgroup_thread_stop, 1, __ATOMIC_RELEASE);
        (void)pthread_join(worker, nullptr);
        return 19;
    }
    if (!cgroup_read_error(MINIOS_LAB_FS_CGROUP_THREAD_CHILD_PROCS, EOPNOTSUPP)) {
        __atomic_store_n(&g_lab_cgroup_thread_stop, 1, __ATOMIC_RELEASE);
        (void)pthread_join(worker, nullptr);
        return 19;
    }
    if (!write_pid_to_cgroup_file(MINIOS_LAB_FS_CGROUP_THREAD_GRAND_THREADS, worker_pid)) {
        __atomic_store_n(&g_lab_cgroup_thread_stop, 1, __ATOMIC_RELEASE);
        (void)pthread_join(worker, nullptr);
        return 20;
    }
    if (!cgroup_procs_has_pid(MINIOS_LAB_FS_CGROUP_THREAD_GRAND_THREADS, worker_pid)) {
        __atomic_store_n(&g_lab_cgroup_thread_stop, 1, __ATOMIC_RELEASE);
        (void)pthread_join(worker, nullptr);
        return 20;
    }
    if (cgroup_procs_has_pid(MINIOS_LAB_FS_CGROUP_THREAD_CHILD_THREADS, worker_pid)) {
        __atomic_store_n(&g_lab_cgroup_thread_stop, 1, __ATOMIC_RELEASE);
        (void)pthread_join(worker, nullptr);
        return 20;
    }
    if (!write_pid_to_cgroup_file_errno(MINIOS_LAB_FS_CGROUP_THREAD_INVALID_PROCS, worker_pid, EOPNOTSUPP)) {
        __atomic_store_n(&g_lab_cgroup_thread_stop, 1, __ATOMIC_RELEASE);
        (void)pthread_join(worker, nullptr);
        return 21;
    }
    if (!write_pid_to_cgroup_file_errno(MINIOS_LAB_FS_CGROUP_THREAD_OTHER_THREADS, worker_pid, EOPNOTSUPP)) {
        __atomic_store_n(&g_lab_cgroup_thread_stop, 1, __ATOMIC_RELEASE);
        (void)pthread_join(worker, nullptr);
        return 22;
    }
    if (!write_text_to_path(MINIOS_LAB_FS_CGROUP_THREAD_CHILD_SUBTREE_CONTROL, "+cpu\n")) {
        __atomic_store_n(&g_lab_cgroup_thread_stop, 1, __ATOMIC_RELEASE);
        (void)pthread_join(worker, nullptr);
        return 23;
    }
    if (!write_text_to_path_errno(MINIOS_LAB_FS_CGROUP_THREAD_CHILD_KILL, "1\n", EOPNOTSUPP)) {
        __atomic_store_n(&g_lab_cgroup_thread_stop, 1, __ATOMIC_RELEASE);
        (void)pthread_join(worker, nullptr);
        return 24;
    }
    if (!write_text_to_path(MINIOS_LAB_FS_CGROUP_THREAD_CHILD_THREADS, "0\n")) {
        __atomic_store_n(&g_lab_cgroup_thread_stop, 1, __ATOMIC_RELEASE);
        (void)pthread_join(worker, nullptr);
        return 25;
    }
    if (!cgroup_procs_has_pid(MINIOS_LAB_FS_CGROUP_THREAD_CHILD_THREADS, static_cast<uint32_t>(getpid()))) {
        __atomic_store_n(&g_lab_cgroup_thread_stop, 1, __ATOMIC_RELEASE);
        (void)pthread_join(worker, nullptr);
        return 25;
    }
    if (!cgroup_procs_has_pid(MINIOS_LAB_FS_CGROUP_THREAD_GRAND_THREADS, worker_pid)) {
        __atomic_store_n(&g_lab_cgroup_thread_stop, 1, __ATOMIC_RELEASE);
        (void)pthread_join(worker, nullptr);
        return 25;
    }
    if (cgroup_procs_has_pid(MINIOS_LAB_FS_CGROUP_THREAD_ROOT_THREADS, static_cast<uint32_t>(getpid()))) {
        __atomic_store_n(&g_lab_cgroup_thread_stop, 1, __ATOMIC_RELEASE);
        (void)pthread_join(worker, nullptr);
        return 25;
    }
    if (!write_text_to_path(MINIOS_LAB_FS_CGROUP_THREAD_CHILD_PROCS, "0\n")) {
        __atomic_store_n(&g_lab_cgroup_thread_stop, 1, __ATOMIC_RELEASE);
        (void)pthread_join(worker, nullptr);
        return 25;
    }
    if (!cgroup_procs_has_pid(MINIOS_LAB_FS_CGROUP_THREAD_CHILD_THREADS, static_cast<uint32_t>(getpid()))) {
        __atomic_store_n(&g_lab_cgroup_thread_stop, 1, __ATOMIC_RELEASE);
        (void)pthread_join(worker, nullptr);
        return 25;
    }
    if (!cgroup_procs_has_pid(MINIOS_LAB_FS_CGROUP_THREAD_CHILD_THREADS, worker_pid)) {
        __atomic_store_n(&g_lab_cgroup_thread_stop, 1, __ATOMIC_RELEASE);
        (void)pthread_join(worker, nullptr);
        return 25;
    }
    if (cgroup_procs_has_pid(MINIOS_LAB_FS_CGROUP_THREAD_GRAND_THREADS, worker_pid)) {
        __atomic_store_n(&g_lab_cgroup_thread_stop, 1, __ATOMIC_RELEASE);
        (void)pthread_join(worker, nullptr);
        return 25;
    }
    if (!cgroup_procs_has_pid(MINIOS_LAB_FS_CGROUP_THREAD_ROOT_PROCS, static_cast<uint32_t>(getpid()))) {
        __atomic_store_n(&g_lab_cgroup_thread_stop, 1, __ATOMIC_RELEASE);
        (void)pthread_join(worker, nullptr);
        return 26;
    }
    if (!write_pid_to_cgroup_file(MINIOS_LAB_FS_CGROUP_THREAD_ROOT_PROCS, static_cast<uint32_t>(getpid()))) {
        __atomic_store_n(&g_lab_cgroup_thread_stop, 1, __ATOMIC_RELEASE);
        (void)pthread_join(worker, nullptr);
        return 27;
    }
    if (!cgroup_procs_has_pid(MINIOS_LAB_FS_CGROUP_THREAD_ROOT_THREADS, static_cast<uint32_t>(getpid()))) {
        __atomic_store_n(&g_lab_cgroup_thread_stop, 1, __ATOMIC_RELEASE);
        (void)pthread_join(worker, nullptr);
        return 27;
    }
    if (!cgroup_procs_has_pid(MINIOS_LAB_FS_CGROUP_THREAD_ROOT_THREADS, worker_pid)) {
        __atomic_store_n(&g_lab_cgroup_thread_stop, 1, __ATOMIC_RELEASE);
        (void)pthread_join(worker, nullptr);
        return 27;
    }
    if (!write_pid_to_cgroup_file(MINIOS_LAB_FS_CGROUP_THREAD_OTHER_PROCS, static_cast<uint32_t>(getpid()))) {
        __atomic_store_n(&g_lab_cgroup_thread_stop, 1, __ATOMIC_RELEASE);
        (void)pthread_join(worker, nullptr);
        return 28;
    }
    if (!cgroup_path_is_group("other-domain")) {
        __atomic_store_n(&g_lab_cgroup_thread_stop, 1, __ATOMIC_RELEASE);
        (void)pthread_join(worker, nullptr);
        return 28;
    }
    if (!cgroup_procs_has_pid(MINIOS_LAB_FS_CGROUP_THREAD_OTHER_THREADS, static_cast<uint32_t>(getpid()))) {
        __atomic_store_n(&g_lab_cgroup_thread_stop, 1, __ATOMIC_RELEASE);
        (void)pthread_join(worker, nullptr);
        return 28;
    }
    if (!cgroup_procs_has_pid(MINIOS_LAB_FS_CGROUP_THREAD_OTHER_THREADS, worker_pid)) {
        __atomic_store_n(&g_lab_cgroup_thread_stop, 1, __ATOMIC_RELEASE);
        (void)pthread_join(worker, nullptr);
        return 28;
    }
    if (cgroup_procs_has_pid(MINIOS_LAB_FS_CGROUP_THREAD_ROOT_PROCS, static_cast<uint32_t>(getpid()))) {
        __atomic_store_n(&g_lab_cgroup_thread_stop, 1, __ATOMIC_RELEASE);
        (void)pthread_join(worker, nullptr);
        return 29;
    }
    if (!write_text_to_path_errno(MINIOS_LAB_FS_CGROUP_THREAD_OTHER_TYPE, "threaded\n", EOPNOTSUPP)) {
        __atomic_store_n(&g_lab_cgroup_thread_stop, 1, __ATOMIC_RELEASE);
        (void)pthread_join(worker, nullptr);
        return 30;
    }
    __atomic_store_n(&g_lab_cgroup_thread_stop, 1, __ATOMIC_RELEASE);
    if (pthread_join(worker, nullptr) != 0) {
        return 31;
    }
    if (!write_pid_to_cgroup_file(MINIOS_LAB_FS_CGROUP_ROOT_PROCS, static_cast<uint32_t>(getpid()))) {
        return 32;
    }
    if (!cgroup_path_is_root()) {
        return 32;
    }
    if (rmdir(MINIOS_LAB_FS_CGROUP_THREAD_GRAND) != 0) {
        return 33;
    }
    if (rmdir(MINIOS_LAB_FS_CGROUP_THREAD_CHILD) != 0) {
        return 33;
    }
    if (rmdir(MINIOS_LAB_FS_CGROUP_THREAD_INVALID) != 0) {
        return 33;
    }
    if (rmdir(MINIOS_LAB_FS_CGROUP_THREAD_OTHER) != 0) {
        return 33;
    }
    if (rmdir(MINIOS_LAB_FS_CGROUP_THREAD_ROOT) != 0) {
        return 33;
    }
    return 0;
}

int32_t cgroup_mount_child() {
    if (syscall(SYS_unshare, MINIOS_LAB_FS_USERNS_NEWNS_FLAG) != 0) {
        return 1;
    }
    if (syscall(SYS_mount, nullptr, "/", nullptr, MS_REC | MS_PRIVATE, nullptr) != 0) {
        return 2;
    }
    if (syscall(SYS_mount, "none", MINIOS_LAB_FS_CGROUP_MOUNT, "cgroup2", 0, "nsdelegate") != 0) {
        return 3;
    }
    char controllers[256]{};
    size_t controllers_length = 0;
    if (!read_status_text(MINIOS_LAB_FS_CGROUP_ROOT_CONTROLLERS, controllers, sizeof(controllers),
                          controllers_length)) {
        return 4;
    }
    if (strstr(controllers, "cpu") == nullptr) {
        return 5;
    }
    if (strstr(controllers, "memory") == nullptr) {
        return 5;
    }
    if (strstr(controllers, "pids") == nullptr) {
        return 5;
    }
    struct stat root_pids_info{};
    errno = 0;
    const auto root_pids_stat = stat(MINIOS_LAB_FS_CGROUP_ROOT_PIDS_MAX, &root_pids_info);
    if (root_pids_stat == 0) {
        return 80;
    }
    if (errno != ENOENT) {
        return 80;
    }
    if (!write_text_to_path(MINIOS_LAB_FS_CGROUP_ROOT_SUBTREE_CONTROL, "+cpu +memory +pids\n")) {
        return 60;
    }
    if (!cgroup_file_contains(MINIOS_LAB_FS_CGROUP_ROOT_SUBTREE_CONTROL, "cpu")) {
        return 61;
    }
    if (!cgroup_file_contains(MINIOS_LAB_FS_CGROUP_ROOT_SUBTREE_CONTROL, "memory")) {
        return 61;
    }
    if (!cgroup_file_contains(MINIOS_LAB_FS_CGROUP_ROOT_SUBTREE_CONTROL, "pids")) {
        return 61;
    }
    if (!cgroup_path_is_root()) {
        return 6;
    }
    if (!cgroup_procs_has_pid(MINIOS_LAB_FS_CGROUP_ROOT_PROCS, static_cast<uint32_t>(getpid()))) {
        return 7;
    }
    if (mkdir(MINIOS_LAB_FS_CGROUP_PARENT, 0755) != 0) {
        return 8;
    }
    if (mkdir(MINIOS_LAB_FS_CGROUP_CHILD, 0755) != 0) {
        return 9;
    }
    if (mkdir(MINIOS_LAB_FS_CGROUP_OUTSIDE, 0755) != 0) {
        return 10;
    }
    if (mkdir(MINIOS_LAB_FS_CGROUP_BUSY, 0755) != 0) {
        return 62;
    }
    if (!cgroup_file_contains(MINIOS_LAB_FS_CGROUP_PARENT_ROOT_CONTROLLERS, "cpu")) {
        return 63;
    }
    if (!cgroup_file_contains(MINIOS_LAB_FS_CGROUP_PARENT_ROOT_CONTROLLERS, "memory")) {
        return 63;
    }
    if (!write_text_to_path(MINIOS_LAB_FS_CGROUP_PARENT_ROOT_SUBTREE_CONTROL, "+cpu +memory +pids\n")) {
        return 64;
    }
    if (!cgroup_file_contains(MINIOS_LAB_FS_CGROUP_CHILD_CONTROLLERS, "cpu")) {
        return 65;
    }
    if (!cgroup_file_contains(MINIOS_LAB_FS_CGROUP_CHILD_CONTROLLERS, "memory")) {
        return 65;
    }
    if (!cgroup_file_contains(MINIOS_LAB_FS_CGROUP_CHILD_CONTROLLERS, "pids")) {
        return 65;
    }
    if (!cgroup_file_contains(MINIOS_LAB_FS_CGROUP_CHILD_PIDS_CONTROLLERS, "pids")) {
        return 65;
    }
    if (!cgroup_file_contains(MINIOS_LAB_FS_CGROUP_CHILD_MEMORY_MAX, "max")) {
        return 66;
    }
    if (!cgroup_file_contains(MINIOS_LAB_FS_CGROUP_CHILD_CPU_MAX, "max")) {
        return 66;
    }
    if (!cgroup_file_contains(MINIOS_LAB_FS_CGROUP_CHILD_MEMORY_EVENTS, "low 0")) {
        return 67;
    }
    if (!cgroup_file_contains(MINIOS_LAB_FS_CGROUP_CHILD_MEMORY_EVENTS, "oom_kill 0")) {
        return 67;
    }
    char peak_text[64]{};
    size_t peak_length = 0;
    if (!read_status_text(MINIOS_LAB_FS_CGROUP_CHILD_MEMORY_PEAK, peak_text, sizeof(peak_text), peak_length)) {
        return 68;
    }
    if (!cgroup_file_contains(MINIOS_LAB_FS_CGROUP_CHILD_CPU_STAT, "usage_usec ")) {
        return 69;
    }
    if (!cgroup_file_contains(MINIOS_LAB_FS_CGROUP_CHILD_CPU_STAT, "nr_throttled ")) {
        return 69;
    }
    if (!cgroup_file_matches(MINIOS_LAB_FS_CGROUP_CHILD_CPU_STAT_LOCAL, "throttled_usec 0\n")) {
        return 69;
    }
    if (!cgroup_file_contains(MINIOS_LAB_FS_CGROUP_ROOT_CPU_STAT_LOCAL, "throttled_usec ")) {
        return 69;
    }
    if (!cgroup_file_contains(MINIOS_LAB_FS_CGROUP_CHILD_MEMORY_STAT, "anon ")) {
        return 122;
    }
    if (!cgroup_file_contains(MINIOS_LAB_FS_CGROUP_CHILD_MEMORY_STAT, "file 0")) {
        return 122;
    }
    if (!cgroup_file_contains(MINIOS_LAB_FS_CGROUP_CHILD_MEMORY_STAT, "kernel ")) {
        return 122;
    }
    if (!cgroup_file_contains(MINIOS_LAB_FS_CGROUP_CHILD_MEMORY_STAT, "slab ")) {
        return 122;
    }
    if (!cgroup_file_contains(MINIOS_LAB_FS_CGROUP_CHILD_MEMORY_STAT, "pagetables 0")) {
        return 122;
    }
    if (!cgroup_file_matches(MINIOS_LAB_FS_CGROUP_CHILD_MEMORY_SWAP_CURRENT, "0\n")) {
        return 128;
    }
    if (!cgroup_file_matches(MINIOS_LAB_FS_CGROUP_CHILD_MEMORY_SWAP_MAX, "max\n")) {
        return 128;
    }
    if (!cgroup_file_contains(MINIOS_LAB_FS_CGROUP_CHILD_MEMORY_SWAP_EVENTS, "high 0")) {
        return 128;
    }
    if (!cgroup_file_contains(MINIOS_LAB_FS_CGROUP_CHILD_MEMORY_SWAP_EVENTS, "max 0")) {
        return 128;
    }
    if (!cgroup_file_contains(MINIOS_LAB_FS_CGROUP_CHILD_MEMORY_SWAP_EVENTS, "fail 0")) {
        return 128;
    }
    if (!write_text_to_path_errno(MINIOS_LAB_FS_CGROUP_CHILD_MEMORY_SWAP_MAX, "bogus\n", EINVAL)) {
        return 129;
    }
    if (!write_text_to_path(MINIOS_LAB_FS_CGROUP_CHILD_MEMORY_SWAP_MAX, "0\n")) {
        return 129;
    }
    if (!cgroup_file_matches(MINIOS_LAB_FS_CGROUP_CHILD_MEMORY_SWAP_MAX, "0\n")) {
        return 129;
    }
    if (!write_text_to_path(MINIOS_LAB_FS_CGROUP_CHILD_MEMORY_SWAP_MAX, "4096\n")) {
        return 129;
    }
    if (!cgroup_file_matches(MINIOS_LAB_FS_CGROUP_CHILD_MEMORY_SWAP_MAX, "4096\n")) {
        return 129;
    }
    if (!write_text_to_path(MINIOS_LAB_FS_CGROUP_CHILD_MEMORY_SWAP_MAX, "max\n")) {
        return 129;
    }
    if (!cgroup_file_matches(MINIOS_LAB_FS_CGROUP_CHILD_MEMORY_SWAP_MAX, "max\n")) {
        return 129;
    }
    if (!cgroup_file_matches(MINIOS_LAB_FS_CGROUP_CHILD_MEMORY_SWAP_HIGH, "max\n")) {
        return 130;
    }
    if (!write_text_to_path_errno(MINIOS_LAB_FS_CGROUP_CHILD_MEMORY_SWAP_HIGH, "bogus\n", EINVAL)) {
        return 130;
    }
    if (!write_text_to_path(MINIOS_LAB_FS_CGROUP_CHILD_MEMORY_SWAP_HIGH, "0\n")) {
        return 130;
    }
    if (!cgroup_file_matches(MINIOS_LAB_FS_CGROUP_CHILD_MEMORY_SWAP_HIGH, "0\n")) {
        return 130;
    }
    if (!write_text_to_path(MINIOS_LAB_FS_CGROUP_CHILD_MEMORY_SWAP_HIGH, "4096\n")) {
        return 130;
    }
    if (!cgroup_file_matches(MINIOS_LAB_FS_CGROUP_CHILD_MEMORY_SWAP_HIGH, "4096\n")) {
        return 130;
    }
    if (!write_text_to_path(MINIOS_LAB_FS_CGROUP_CHILD_MEMORY_SWAP_HIGH, "max\n")) {
        return 130;
    }
    if (!cgroup_file_matches(MINIOS_LAB_FS_CGROUP_CHILD_MEMORY_SWAP_HIGH, "max\n")) {
        return 130;
    }
    if (!cgroup_file_matches(MINIOS_LAB_FS_CGROUP_CHILD_MEMORY_SWAP_PEAK, "0\n")) {
        return 131;
    }
    if (!write_text_to_path(MINIOS_LAB_FS_CGROUP_CHILD_MEMORY_SWAP_PEAK, "reset\n")) {
        return 131;
    }
    if (!cgroup_file_matches(MINIOS_LAB_FS_CGROUP_CHILD_MEMORY_SWAP_PEAK, "0\n")) {
        return 131;
    }
    if (!write_text_to_path(MINIOS_LAB_FS_CGROUP_CHILD_MEMORY_PEAK, "reset\n")) {
        return 132;
    }
    char peak_after_reset[64]{};
    size_t peak_after_reset_length = 0;
    if (!read_status_text(MINIOS_LAB_FS_CGROUP_CHILD_MEMORY_PEAK, peak_after_reset, sizeof(peak_after_reset),
                          peak_after_reset_length)) {
        return 132;
    }
    if (!cgroup_file_contains(MINIOS_LAB_FS_CGROUP_ROOT_STAT, "nr_descendants ")) {
        return 123;
    }
    if (mkdir(MINIOS_LAB_FS_CGROUP_STAT_GROUP, 0755) != 0) {
        return 124;
    }
    if (mkdir(MINIOS_LAB_FS_CGROUP_STAT_A, 0755) != 0) {
        return 124;
    }
    if (mkdir(MINIOS_LAB_FS_CGROUP_STAT_B, 0755) != 0) {
        return 124;
    }
    if (!cgroup_file_contains(MINIOS_LAB_FS_CGROUP_STAT_FILE, "nr_descendants 2")) {
        return 125;
    }
    if (!cgroup_file_contains(MINIOS_LAB_FS_CGROUP_STAT_FILE, "nr_dying_descendants 0")) {
        return 125;
    }
    if (rmdir(MINIOS_LAB_FS_CGROUP_STAT_B) != 0) {
        return 126;
    }
    if (rmdir(MINIOS_LAB_FS_CGROUP_STAT_A) != 0) {
        return 126;
    }
    if (!cgroup_file_contains(MINIOS_LAB_FS_CGROUP_STAT_FILE, "nr_descendants 0")) {
        return 127;
    }
    if (rmdir(MINIOS_LAB_FS_CGROUP_STAT_GROUP) != 0) {
        return 127;
    }
    if (mkdir(MINIOS_LAB_FS_CGROUP_PIDS_GROUP, 0755) != 0) {
        return 81;
    }
    if (!cgroup_file_matches(MINIOS_LAB_FS_CGROUP_PIDS_GROUP_MAX, "max\n")) {
        return 82;
    }
    if (!cgroup_file_matches(MINIOS_LAB_FS_CGROUP_PIDS_GROUP_CURRENT, "0\n")) {
        return 82;
    }
    if (!cgroup_file_matches(MINIOS_LAB_FS_CGROUP_PIDS_GROUP_PEAK, "0\n")) {
        return 82;
    }
    if (!cgroup_file_matches(MINIOS_LAB_FS_CGROUP_PIDS_GROUP_EVENTS, "max 0\n")) {
        return 82;
    }
    if (!cgroup_file_matches(MINIOS_LAB_FS_CGROUP_PIDS_GROUP_EVENTS_LOCAL, "max 0\n")) {
        return 82;
    }
    if (!cgroup_file_matches(MINIOS_LAB_FS_CGROUP_PARENT_PIDS_CURRENT, "0\n")) {
        return 82;
    }
    if (!cgroup_file_matches(MINIOS_LAB_FS_CGROUP_PARENT_PIDS_PEAK, "0\n")) {
        return 82;
    }
    if (!write_text_to_path_errno(MINIOS_LAB_FS_CGROUP_PIDS_GROUP_MAX, "bogus\n", EINVAL)) {
        return 83;
    }
    if (!write_text_to_path_errno(MINIOS_LAB_FS_CGROUP_PIDS_GROUP_MAX, "-1\n", EINVAL)) {
        return 83;
    }
    if (!write_text_to_path_errno(MINIOS_LAB_FS_CGROUP_PIDS_GROUP_MAX, "4194305\n", EINVAL)) {
        return 83;
    }
    if (!write_text_to_path(MINIOS_LAB_FS_CGROUP_PIDS_GROUP_MAX, "0\n")) {
        return 84;
    }
    if (!cgroup_file_matches(MINIOS_LAB_FS_CGROUP_PIDS_GROUP_MAX, "0\n")) {
        return 84;
    }
    if (!write_pid_to_cgroup_file(MINIOS_LAB_FS_CGROUP_PIDS_GROUP_PROCS, static_cast<uint32_t>(getpid()))) {
        return 85;
    }
    if (!cgroup_file_matches(MINIOS_LAB_FS_CGROUP_PIDS_GROUP_CURRENT, "1\n")) {
        return 86;
    }
    if (!cgroup_file_matches(MINIOS_LAB_FS_CGROUP_PIDS_GROUP_PEAK, "1\n")) {
        return 86;
    }
    if (!cgroup_file_matches(MINIOS_LAB_FS_CGROUP_PARENT_PIDS_CURRENT, "1\n")) {
        return 86;
    }
    if (!cgroup_file_matches(MINIOS_LAB_FS_CGROUP_PARENT_PIDS_PEAK, "1\n")) {
        return 86;
    }
    errno = 0;
    const auto rejected_child = fork();
    if (rejected_child != -1 || errno != EAGAIN) {
        if (rejected_child == 0) {
            _exit(0);
        }
        if (rejected_child > 0) {
            int32_t rejected_status = 0;
            (void)waitpid(rejected_child, &rejected_status, 0);
        }
        return 87;
    }
    if (!cgroup_file_matches(MINIOS_LAB_FS_CGROUP_PIDS_GROUP_EVENTS, "max 1\n")) {
        return 88;
    }
    if (!cgroup_file_matches(MINIOS_LAB_FS_CGROUP_PIDS_GROUP_EVENTS_LOCAL, "max 1\n")) {
        return 88;
    }
    if (!cgroup_file_matches(MINIOS_LAB_FS_CGROUP_PARENT_PIDS_EVENTS, "max 1\n")) {
        return 88;
    }
    if (!cgroup_file_matches(MINIOS_LAB_FS_CGROUP_PARENT_PIDS_EVENTS_LOCAL, "max 0\n")) {
        return 88;
    }
    if (!write_text_to_path(MINIOS_LAB_FS_CGROUP_PIDS_GROUP_MAX, "max\n")) {
        return 89;
    }
    if (!write_pid_to_cgroup_file(MINIOS_LAB_FS_CGROUP_ROOT_PROCS, static_cast<uint32_t>(getpid()))) {
        return 90;
    }
    if (!cgroup_file_matches(MINIOS_LAB_FS_CGROUP_PIDS_GROUP_CURRENT, "0\n")) {
        return 91;
    }
    if (!cgroup_file_matches(MINIOS_LAB_FS_CGROUP_PIDS_GROUP_PEAK, "1\n")) {
        return 91;
    }
    if (!cgroup_file_matches(MINIOS_LAB_FS_CGROUP_PARENT_PIDS_CURRENT, "0\n")) {
        return 91;
    }
    if (rmdir(MINIOS_LAB_FS_CGROUP_PIDS_GROUP) != 0) {
        return 92;
    }
    if (!cgroup_path_missing(MINIOS_LAB_FS_CGROUP_ROOT_FREEZE)) {
        return 95;
    }
    if (!cgroup_path_missing(MINIOS_LAB_FS_CGROUP_ROOT_KILL)) {
        return 95;
    }
    if (mkdir(MINIOS_LAB_FS_CGROUP_FREEZE_DIR, 0755) != 0) {
        return 96;
    }
    if (mkdir(MINIOS_LAB_FS_CGROUP_FREEZE_SUB, 0755) != 0) {
        return 96;
    }
    if (!cgroup_file_matches(MINIOS_LAB_FS_CGROUP_FREEZE_FILE, "0\n")) {
        return 97;
    }
    if (!cgroup_file_matches(MINIOS_LAB_FS_CGROUP_FREEZE_SUB_FILE, "0\n")) {
        return 97;
    }
    if (!cgroup_file_contains(MINIOS_LAB_FS_CGROUP_FREEZE_EVENTS, "frozen 0")) {
        return 97;
    }
    if (!cgroup_file_contains(MINIOS_LAB_FS_CGROUP_FREEZE_SUB_EVENTS, "frozen 0")) {
        return 97;
    }
    if (!write_text_to_path_errno(MINIOS_LAB_FS_CGROUP_FREEZE_FILE, "2\n", ERANGE)) {
        return 98;
    }
    if (!write_text_to_path_errno(MINIOS_LAB_FS_CGROUP_FREEZE_FILE, "-1\n", ERANGE)) {
        return 98;
    }
    if (!write_text_to_path_errno(MINIOS_LAB_FS_CGROUP_FREEZE_FILE, "bogus\n", EINVAL)) {
        return 98;
    }
    int32_t freeze_start[2]{};
    int32_t freeze_heartbeat[2]{};
    if (pipe(freeze_start) != 0) {
        return 99;
    }
    if (pipe2(freeze_heartbeat, O_NONBLOCK) != 0) {
        close(freeze_start[0]);
        close(freeze_start[1]);
        return 99;
    }
    const auto freeze_child = fork();
    if (freeze_child < 0) {
        close(freeze_start[0]);
        close(freeze_start[1]);
        close(freeze_heartbeat[0]);
        close(freeze_heartbeat[1]);
        return 100;
    }
    if (!freeze_child) {
        close(freeze_start[1]);
        close(freeze_heartbeat[0]);
        char command = 0;
        while (read(freeze_start[0], &command, 1) != 1) {
        }
        close(freeze_start[0]);
        for (;;) {
            const char beat = 'h';
            (void)write(freeze_heartbeat[1], &beat, 1);
            struct timespec delay{};
            delay.tv_nsec = MINIOS_LAB_FS_CGROUP_FREEZE_DELAY_NS;
            (void)nanosleep(&delay, nullptr);
        }
    }
    close(freeze_start[0]);
    close(freeze_heartbeat[1]);
    if (!write_pid_to_cgroup_file(MINIOS_LAB_FS_CGROUP_FREEZE_PROCS, static_cast<uint32_t>(freeze_child))) {
        kill(freeze_child, SIGKILL);
        close(freeze_start[1]);
        close(freeze_heartbeat[0]);
        return 100;
    }
    if (!pipe_write_byte(freeze_start[1])) {
        kill(freeze_child, SIGKILL);
        close(freeze_start[1]);
        close(freeze_heartbeat[0]);
        return 101;
    }
    close(freeze_start[1]);
    if (!cgroup_wait_pipe_byte(freeze_heartbeat[0])) {
        kill(freeze_child, SIGKILL);
        close(freeze_heartbeat[0]);
        return 102;
    }
    if (!write_text_to_path(MINIOS_LAB_FS_CGROUP_FREEZE_FILE, "1\n")) {
        kill(freeze_child, SIGKILL);
        close(freeze_heartbeat[0]);
        return 103;
    }
    if (!cgroup_wait_contains(MINIOS_LAB_FS_CGROUP_FREEZE_EVENTS, "frozen 1")) {
        kill(freeze_child, SIGKILL);
        close(freeze_heartbeat[0]);
        return 104;
    }
    if (!cgroup_wait_contains(MINIOS_LAB_FS_CGROUP_FREEZE_SUB_EVENTS, "frozen 1")) {
        kill(freeze_child, SIGKILL);
        close(freeze_heartbeat[0]);
        return 104;
    }
    if (!cgroup_file_matches(MINIOS_LAB_FS_CGROUP_FREEZE_FILE, "1\n")) {
        kill(freeze_child, SIGKILL);
        close(freeze_heartbeat[0]);
        return 105;
    }
    if (!cgroup_file_matches(MINIOS_LAB_FS_CGROUP_FREEZE_SUB_FILE, "0\n")) {
        kill(freeze_child, SIGKILL);
        close(freeze_heartbeat[0]);
        return 105;
    }
    if (!cgroup_drain_pipe(freeze_heartbeat[0])) {
        kill(freeze_child, SIGKILL);
        close(freeze_heartbeat[0]);
        return 106;
    }
    {
        struct timespec pause{};
        pause.tv_nsec = MINIOS_LAB_FS_CGROUP_FREEZE_DELAY_NS * 6;
        (void)nanosleep(&pause, nullptr);
    }
    errno = 0;
    char frozen_byte = 0;
    if (read(freeze_heartbeat[0], &frozen_byte, 1) != -1) {
        kill(freeze_child, SIGKILL);
        close(freeze_heartbeat[0]);
        return 107;
    }
    if (errno != EAGAIN) {
        kill(freeze_child, SIGKILL);
        close(freeze_heartbeat[0]);
        return 107;
    }
    if (!write_text_to_path(MINIOS_LAB_FS_CGROUP_FREEZE_FILE, "0\n")) {
        kill(freeze_child, SIGKILL);
        close(freeze_heartbeat[0]);
        return 108;
    }
    if (!cgroup_wait_contains(MINIOS_LAB_FS_CGROUP_FREEZE_EVENTS, "frozen 0")) {
        kill(freeze_child, SIGKILL);
        close(freeze_heartbeat[0]);
        return 109;
    }
    if (!cgroup_wait_contains(MINIOS_LAB_FS_CGROUP_FREEZE_SUB_EVENTS, "frozen 0")) {
        kill(freeze_child, SIGKILL);
        close(freeze_heartbeat[0]);
        return 109;
    }
    if (!cgroup_wait_pipe_byte(freeze_heartbeat[0])) {
        kill(freeze_child, SIGKILL);
        close(freeze_heartbeat[0]);
        return 110;
    }
    close(freeze_heartbeat[0]);
    kill(freeze_child, SIGKILL);
    int32_t freeze_status = 0;
    if (waitpid(freeze_child, &freeze_status, 0) != freeze_child) {
        return 111;
    }
    if (rmdir(MINIOS_LAB_FS_CGROUP_FREEZE_SUB) != 0) {
        return 112;
    }
    if (rmdir(MINIOS_LAB_FS_CGROUP_FREEZE_DIR) != 0) {
        return 112;
    }
    if (mkdir(MINIOS_LAB_FS_CGROUP_KILL_DIR, 0755) != 0) {
        return 113;
    }
    if (mkdir(MINIOS_LAB_FS_CGROUP_KILL_INNER, 0755) != 0) {
        return 113;
    }
    if (!write_text_to_path_errno(MINIOS_LAB_FS_CGROUP_KILL_FILE, "0\n", ERANGE)) {
        return 114;
    }
    if (!write_text_to_path_errno(MINIOS_LAB_FS_CGROUP_KILL_FILE, "2\n", ERANGE)) {
        return 114;
    }
    if (!write_text_to_path_errno(MINIOS_LAB_FS_CGROUP_KILL_FILE, "bogus\n", EINVAL)) {
        return 114;
    }
    int32_t kill_pipe[2]{};
    if (pipe(kill_pipe) != 0) {
        return 115;
    }
    const auto kill_child = fork();
    if (kill_child < 0) {
        close(kill_pipe[0]);
        close(kill_pipe[1]);
        return 116;
    }
    if (!kill_child) {
        close(kill_pipe[1]);
        char byte = 0;
        (void)read(kill_pipe[0], &byte, 1);
        _exit(0);
    }
    close(kill_pipe[0]);
    if (!write_pid_to_cgroup_file(MINIOS_LAB_FS_CGROUP_KILL_INNER_PROCS, static_cast<uint32_t>(kill_child))) {
        kill(kill_child, SIGKILL);
        close(kill_pipe[1]);
        return 117;
    }
    if (!write_text_to_path(MINIOS_LAB_FS_CGROUP_KILL_FILE, "1\n")) {
        kill(kill_child, SIGKILL);
        close(kill_pipe[1]);
        return 118;
    }
    int32_t kill_status = 0;
    if (waitpid(kill_child, &kill_status, 0) != kill_child) {
        close(kill_pipe[1]);
        return 119;
    }
    close(kill_pipe[1]);
    if (!WIFSIGNALED(kill_status) || WTERMSIG(kill_status) != SIGKILL) {
        return 120;
    }
    if (rmdir(MINIOS_LAB_FS_CGROUP_KILL_INNER) != 0) {
        return 121;
    }
    if (rmdir(MINIOS_LAB_FS_CGROUP_KILL_DIR) != 0) {
        return 121;
    }
    if (!write_text_to_path_errno(MINIOS_LAB_FS_CGROUP_ROOT_SUBTREE_CONTROL, "-cpu\n", EBUSY)) {
        return 70;
    }
    if (!write_text_to_path_errno(MINIOS_LAB_FS_CGROUP_PARENT_ROOT_SUBTREE_CONTROL, "+bogus\n", EINVAL)) {
        return 71;
    }
    if (!write_pid_to_cgroup_file(MINIOS_LAB_FS_CGROUP_BUSY_PROCS, static_cast<uint32_t>(getpid()))) {
        return 72;
    }
    if (!write_text_to_path_errno(MINIOS_LAB_FS_CGROUP_BUSY_SUBTREE_CONTROL, "+memory\n", EBUSY)) {
        return 75;
    }
    if (!write_text_to_path(MINIOS_LAB_FS_CGROUP_BUSY_SUBTREE_CONTROL, "+cpu\n")) {
        return 73;
    }
    if (!write_text_to_path(MINIOS_LAB_FS_CGROUP_BUSY_SUBTREE_CONTROL, "+pids\n")) {
        return 93;
    }
    if (!write_text_to_path(MINIOS_LAB_FS_CGROUP_BUSY_SUBTREE_CONTROL, "-pids\n")) {
        return 94;
    }
    if (!write_text_to_path(MINIOS_LAB_FS_CGROUP_BUSY_SUBTREE_CONTROL, "-cpu\n")) {
        return 76;
    }
    if (!write_text_to_path(MINIOS_LAB_FS_CGROUP_OUTSIDE_SUBTREE_CONTROL, "+memory\n")) {
        return 77;
    }
    if (!write_pid_to_cgroup_file_errno(MINIOS_LAB_FS_CGROUP_OUTSIDE_PROCS, static_cast<uint32_t>(getpid()), EBUSY)) {
        return 78;
    }
    if (!write_text_to_path(MINIOS_LAB_FS_CGROUP_OUTSIDE_SUBTREE_CONTROL, "-memory\n")) {
        return 79;
    }
    if (!write_pid_to_cgroup_file(MINIOS_LAB_FS_CGROUP_CHILD_PROCS, static_cast<uint32_t>(getpid()))) {
        return 11;
    }
    if (rmdir(MINIOS_LAB_FS_CGROUP_BUSY) != 0) {
        return 74;
    }
    if (!cgroup_path_is_group("parent/child")) {
        return 12;
    }
    if (!cgroup_procs_has_pid(MINIOS_LAB_FS_CGROUP_CHILD_PROCS, static_cast<uint32_t>(getpid()))) {
        return 13;
    }
    if (cgroup_procs_has_pid(MINIOS_LAB_FS_CGROUP_PARENT_PROCS, static_cast<uint32_t>(getpid()))) {
        return 14;
    }
    if (cgroup_procs_has_pid(MINIOS_LAB_FS_CGROUP_ROOT_PROCS, static_cast<uint32_t>(getpid()))) {
        return 15;
    }
    if (rmdir(MINIOS_LAB_FS_CGROUP_CHILD) != -1) {
        return 16;
    }
    const auto peak_result = cgroup_memory_peak_fd_checks();
    if (peak_result) {
        return 200 + peak_result;
    }
    if (!cgroup_path_is_root()) {
        return 18;
    }
    if (rmdir(MINIOS_LAB_FS_CGROUP_CHILD) != 0) {
        return 19;
    }
    if (rmdir(MINIOS_LAB_FS_CGROUP_PARENT) != 0) {
        return 20;
    }
    if (rmdir(MINIOS_LAB_FS_CGROUP_OUTSIDE) != 0) {
        return 21;
    }
    if (mkdir(MINIOS_LAB_FS_CGROUP_GROUP_A, 0755) != 0) {
        return 22;
    }
    const auto cgroup_dir_fd = open(MINIOS_LAB_FS_CGROUP_GROUP_A, O_RDONLY | O_DIRECTORY);
    if (cgroup_dir_fd < 0) {
        return 50;
    }
    int ready[2]{};
    if (pipe(ready) != 0) {
        close(cgroup_dir_fd);
        return 51;
    }
    LabCloneArgs args{};
    args.flags = MINIOS_LAB_FS_USERNS_CLONE3_CLONE_INTO_CGROUP;
    args.exit_signal = MINIOS_LAB_FS_USERNS_SIGCHLD_FLAG;
    args.cgroup = static_cast<uint64_t>(cgroup_dir_fd);
    const auto cgroup_child = syscall(SYS_clone3, &args, sizeof(args));
    if (cgroup_child < 0) {
        close(ready[0]);
        close(ready[1]);
        close(cgroup_dir_fd);
        return 52;
    }
    if (!cgroup_child) {
        close(ready[1]);
        char byte = 0;
        (void)read(ready[0], &byte, 1);
        _exit(0);
    }
    close(ready[0]);
    if (!cgroup_procs_has_pid(MINIOS_LAB_FS_CGROUP_GROUP_A_PROCS, static_cast<uint32_t>(cgroup_child))) {
        close(ready[1]);
        close(cgroup_dir_fd);
        return 53;
    }
    const char go = 1;
    (void)write(ready[1], &go, 1);
    close(ready[1]);
    int32_t cgroup_status = 0;
    if (waitpid(static_cast<pid_t>(cgroup_child), &cgroup_status, 0) != static_cast<pid_t>(cgroup_child)) {
        close(cgroup_dir_fd);
        return 54;
    }
    close(cgroup_dir_fd);
    if (!WIFEXITED(cgroup_status) || WEXITSTATUS(cgroup_status) != 0) {
        return 55;
    }
    int helper_pipe[2]{};
    if (pipe(helper_pipe) != 0) {
        return 23;
    }
    const auto helper = fork();
    if (helper < 0) {
        close(helper_pipe[0]);
        close(helper_pipe[1]);
        return 23;
    }
    if (!helper) {
        close(helper_pipe[1]);
        char block = 0;
        (void)read(helper_pipe[0], &block, 1);
        _exit(0);
    }
    close(helper_pipe[0]);
    if (!write_pid_to_cgroup_file(MINIOS_LAB_FS_CGROUP_GROUP_A_PROCS, static_cast<uint32_t>(getpid()))) {
        close(helper_pipe[1]);
        kill(static_cast<pid_t>(helper), SIGKILL);
        int32_t cleanup = 0;
        (void)waitpid(static_cast<pid_t>(helper), &cleanup, 0);
        return 23;
    }
    if (!cgroup_path_is_group("groupA")) {
        return 24;
    }
    const auto root_ns_fd = open("/proc/self/ns/cgroup", O_RDONLY);
    if (root_ns_fd < 0) {
        return 25;
    }
    if (syscall(SYS_unshare, MINIOS_LAB_FS_USERNS_NEWCGROUP_FLAG) != 0) {
        close(root_ns_fd);
        return 26;
    }
    if (!cgroup_path_is_root()) {
        close(root_ns_fd);
        return 27;
    }
    if (syscall(SYS_mount, "none", MINIOS_LAB_FS_CGROUP_NS_MOUNT, "cgroup2", 0, "") != 0) {
        close(root_ns_fd);
        return 28;
    }
    if (!cgroup_procs_has_pid(MINIOS_LAB_FS_CGROUP_NS_ROOT_PROCS, static_cast<uint32_t>(getpid()))) {
        close(root_ns_fd);
        return 29;
    }
    if (!write_text_to_path_errno(MINIOS_LAB_FS_CGROUP_NS_ROOT_MEMORY_MAX, "4096\n", EPERM)) {
        close(root_ns_fd);
        return 56;
    }
    struct stat info{};
    if (stat(MINIOS_LAB_FS_CGROUP_NS_OUTSIDE, &info) != -1) {
        close(root_ns_fd);
        return 30;
    }
    if (errno != ENOENT) {
        close(root_ns_fd);
        return 30;
    }
    if (stat(MINIOS_LAB_FS_CGROUP_NS_GROUP_A, &info) != -1) {
        close(root_ns_fd);
        return 31;
    }
    if (errno != ENOENT) {
        close(root_ns_fd);
        return 31;
    }
    if (mkdir(MINIOS_LAB_FS_CGROUP_NS_INNER, 0755) != 0) {
        close(root_ns_fd);
        return 32;
    }
    if (!write_pid_to_cgroup_file_errno(MINIOS_LAB_FS_CGROUP_NS_INNER_PROCS, static_cast<uint32_t>(helper), ENOENT)) {
        close(root_ns_fd);
        return 57;
    }
    if (!write_pid_to_cgroup_file(MINIOS_LAB_FS_CGROUP_NS_INNER_PROCS, static_cast<uint32_t>(getpid()))) {
        close(root_ns_fd);
        return 33;
    }
    if (!cgroup_path_is_group("inner")) {
        close(root_ns_fd);
        return 34;
    }
    if (cgroup_procs_has_pid(MINIOS_LAB_FS_CGROUP_NS_ROOT_PROCS, static_cast<uint32_t>(getpid()))) {
        close(root_ns_fd);
        return 35;
    }
    if (!cgroup_procs_has_pid(MINIOS_LAB_FS_CGROUP_NS_INNER_PROCS, static_cast<uint32_t>(getpid()))) {
        close(root_ns_fd);
        return 36;
    }
    if (!cgroup_procs_has_pid(MINIOS_LAB_FS_CGROUP_GROUP_A_INNER_PROCS, static_cast<uint32_t>(getpid()))) {
        close(root_ns_fd);
        return 37;
    }
    if (syscall(SYS_setns, root_ns_fd, MINIOS_LAB_FS_USERNS_NEWCGROUP_FLAG) != 0) {
        close(root_ns_fd);
        return 38;
    }
    if (!cgroup_path_is_group("groupA/inner")) {
        close(root_ns_fd);
        return 39;
    }
    if (!write_pid_to_cgroup_file(MINIOS_LAB_FS_CGROUP_ROOT_PROCS, static_cast<uint32_t>(getpid()))) {
        close(root_ns_fd);
        return 40;
    }
    if (!cgroup_path_is_root()) {
        close(root_ns_fd);
        return 41;
    }
    if (syscall(SYS_umount2, MINIOS_LAB_FS_CGROUP_NS_MOUNT, 0) != 0) {
        close(root_ns_fd);
        return 42;
    }
    if (rmdir(MINIOS_LAB_FS_CGROUP_GROUP_A_INNER) != 0) {
        close(root_ns_fd);
        return 43;
    }
    if (rmdir(MINIOS_LAB_FS_CGROUP_GROUP_A) != 0) {
        close(root_ns_fd);
        return 44;
    }
    const auto ns_migration_result = run_cgroup_pid_namespace_migration();
    if (ns_migration_result != 0) {
        close(root_ns_fd);
        return 145 + ns_migration_result;
    }
    const auto threaded_result = run_cgroup_threaded_mode();
    if (threaded_result != 0) {
        close(root_ns_fd);
        return 140 + threaded_result;
    }
    if (syscall(SYS_umount2, MINIOS_LAB_FS_CGROUP_MOUNT, 0) != 0) {
        close(root_ns_fd);
        return 45;
    }
    close(root_ns_fd);
    const char release = 1;
    (void)write(helper_pipe[1], &release, 1);
    close(helper_pipe[1]);
    int32_t helper_status = 0;
    (void)waitpid(static_cast<pid_t>(helper), &helper_status, 0);
    return 0;
}

int32_t run_cgroup_mount_view() {
    (void)mkdir(MINIOS_LAB_FS_CGROUP_MOUNT, 0755);
    (void)mkdir(MINIOS_LAB_FS_CGROUP_NS_MOUNT, 0755);
    const auto child = fork();
    if (child < 0) {
        return 1;
    }
    if (!child) {
        _exit(cgroup_mount_child());
    }
    int32_t status = 0;
    const auto waited = waitpid(child, &status, 0);
    if (waited != child) {
        return 2;
    }
    if (!WIFEXITED(status)) {
        return 3;
    }
    if (WEXITSTATUS(status) != 0) {
        return 100 + WEXITSTATUS(status);
    }
    if (open(MINIOS_LAB_FS_CGROUP_ROOT_PROCS, O_RDONLY) != -1 || errno != ENOENT) {
        return 4;
    }
    (void)rmdir(MINIOS_LAB_FS_CGROUP_NS_MOUNT);
    (void)rmdir(MINIOS_LAB_FS_CGROUP_MOUNT);
    return 0;
}

volatile sig_atomic_t g_lab_timer_signal_count = 0;
volatile sig_atomic_t g_lab_timer_signal_code = 0;
volatile sig_atomic_t g_lab_timer_signal_timer = 0;
volatile sig_atomic_t g_lab_timer_signal_value = 0;
volatile sig_atomic_t g_lab_timer_signal_overrun = 0;
volatile sig_atomic_t g_lab_timer_signal_tid = 0;
volatile sig_atomic_t g_lab_timer_worker_stop = 0;

void lab_timer_signal_handler(int, siginfo_t* info, void*) {
    g_lab_timer_signal_count = g_lab_timer_signal_count + 1;
    g_lab_timer_signal_tid = static_cast<sig_atomic_t>(syscall(SYS_gettid));
    if (!info) {
        return;
    }
    g_lab_timer_signal_code = info->si_code;
    g_lab_timer_signal_timer = info->si_timerid;
    g_lab_timer_signal_value = info->si_value.sival_int;
    g_lab_timer_signal_overrun = info->si_overrun;
}

void* lab_timer_worker(void* raw) {
    auto* const tid_out = static_cast<int32_t*>(raw);
    *tid_out = static_cast<int32_t>(syscall(SYS_gettid));
    while (!g_lab_timer_worker_stop) {
        struct timespec delay{};
        delay.tv_nsec = MINIOS_LAB_FS_TIMER_WORKER_DELAY_NS;
        (void)nanosleep(&delay, nullptr);
    }
    return nullptr;
}

bool lab_cpu_clock_reaches(clockid_t clock, int64_t start_ns, int64_t delta_ns) {
    int64_t wall_start = 0;
    if (!read_clock_ns(CLOCK_MONOTONIC, wall_start)) {
        return false;
    }
    for (;;) {
        int64_t current = 0;
        if (!read_clock_ns(clock, current)) {
            return false;
        }
        if (current - start_ns >= delta_ns) {
            return true;
        }
        int64_t wall = 0;
        if (!read_clock_ns(CLOCK_MONOTONIC, wall)) {
            return false;
        }
        if (wall - wall_start >= MINIOS_LAB_FS_TIMER_CPU_WALL_TIMEOUT_NS) {
            return false;
        }
    }
}

bool lab_wait_timer_signal_spin() {
    int64_t wall_start = 0;
    if (!read_clock_ns(CLOCK_MONOTONIC, wall_start)) {
        return false;
    }
    while (!g_lab_timer_signal_count) {
        int64_t wall = 0;
        if (!read_clock_ns(CLOCK_MONOTONIC, wall)) {
            return false;
        }
        if (wall - wall_start >= MINIOS_LAB_FS_TIMER_CPU_WALL_TIMEOUT_NS) {
            return false;
        }
    }
    return true;
}

bool lab_timer_elapsed_ok(clockid_t clock, int64_t start_ns) {
    int64_t end_ns = 0;
    if (!read_clock_ns(clock, end_ns)) {
        return false;
    }
    const auto elapsed = end_ns - start_ns;
    return elapsed >= MINIOS_LAB_FS_TIMER_MIN_ELAPSED_NS && elapsed <= MINIOS_LAB_FS_TIMER_MAX_ELAPSED_NS;
}

int32_t lab_timerfd_absolute_check(clockid_t clock) {
    const auto fd = timerfd_create(clock, TFD_CLOEXEC);
    if (fd < 0) {
        return 1;
    }
    struct itimerspec value{};
    if (timerfd_gettime(fd, &value) != 0) {
        close(fd);
        return 2;
    }
    if (value.it_value.tv_sec != 0 || value.it_value.tv_nsec != 0) {
        close(fd);
        return 2;
    }
    int64_t start_ns = 0;
    if (!read_clock_ns(clock, start_ns)) {
        close(fd);
        return 3;
    }
    value.it_value.tv_sec = start_ns / MINIOS_LAB_FS_TIME_NS_PER_SECOND;
    value.it_value.tv_nsec =
        static_cast<long>((start_ns % MINIOS_LAB_FS_TIME_NS_PER_SECOND) + MINIOS_LAB_FS_TIMER_SHORT_NS);
    if (value.it_value.tv_nsec >= 1000000000L) {
        value.it_value.tv_sec += 1;
        value.it_value.tv_nsec -= 1000000000L;
    }
    if (timerfd_settime(fd, TFD_TIMER_ABSTIME, &value, nullptr) != 0) {
        close(fd);
        return 4;
    }
    uint64_t expirations = 0;
    if (read(fd, &expirations, sizeof(expirations)) != static_cast<ssize_t>(sizeof(expirations))) {
        close(fd);
        return 5;
    }
    if (expirations != 1) {
        close(fd);
        return 6;
    }
    if (!lab_timer_elapsed_ok(clock, start_ns)) {
        close(fd);
        return 7;
    }
    close(fd);
    return 0;
}

int32_t lab_timerfd_cancel_check() {
    int32_t result = 0;
    int32_t cancel_fd = -1;
    int32_t plain_fd = -1;
    bool clock_changed = false;
    struct timespec start{};
    if (clock_gettime(CLOCK_REALTIME, &start) != 0) {
        return 1;
    }
    cancel_fd = timerfd_create(CLOCK_REALTIME, TFD_NONBLOCK | TFD_CLOEXEC);
    if (cancel_fd < 0) {
        return 2;
    }
    plain_fd = timerfd_create(CLOCK_REALTIME, TFD_NONBLOCK | TFD_CLOEXEC);
    if (plain_fd < 0) {
        close(cancel_fd);
        return 3;
    }
    do {
        struct itimerspec value{};
        value.it_value = start;
        value.it_value.tv_sec += MINIOS_LAB_FS_TIMER_REALTIME_DEADLINE_SECONDS;
        if (timerfd_settime(cancel_fd, TFD_TIMER_ABSTIME | TFD_TIMER_CANCEL_ON_SET, &value, nullptr) != 0) {
            result = 4;
            break;
        }
        if (timerfd_settime(plain_fd, TFD_TIMER_ABSTIME, &value, nullptr) != 0) {
            result = 5;
            break;
        }
        uint64_t ticks = 0;
        errno = 0;
        if (read(cancel_fd, &ticks, sizeof(ticks)) != -1 || errno != EAGAIN) {
            result = 6;
            break;
        }
        errno = 0;
        if (read(plain_fd, &ticks, sizeof(ticks)) != -1 || errno != EAGAIN) {
            result = 7;
            break;
        }
        struct timespec shifted = start;
        shifted.tv_sec += MINIOS_LAB_FS_TIMER_REALTIME_JUMP_SECONDS;
        if (clock_settime(CLOCK_REALTIME, &shifted) != 0) {
            result = 8;
            break;
        }
        clock_changed = true;
        struct timespec observed{};
        if (clock_gettime(CLOCK_REALTIME, &observed) != 0) {
            result = 9;
            break;
        }
        const auto tolerance = MINIOS_LAB_FS_TIMER_REALTIME_TOLERANCE_SECONDS;
        if (observed.tv_sec < shifted.tv_sec || observed.tv_sec > shifted.tv_sec + tolerance) {
            result = 9;
            break;
        }
        errno = 0;
        if (read(cancel_fd, &ticks, sizeof(ticks)) != -1 || errno != ECANCELED) {
            result = 10;
            break;
        }
        errno = 0;
        if (read(plain_fd, &ticks, sizeof(ticks)) != -1 || errno != EAGAIN) {
            result = 11;
            break;
        }
    } while (false);
    if (clock_changed) {
        if (clock_settime(CLOCK_REALTIME, &start) != 0 && result == 0) {
            result = 12;
        }
    }
    close(plain_fd);
    close(cancel_fd);
    return result;
}

int32_t run_timer_checks() {
    int64_t start_ns = 0;
    if (!read_clock_ns(CLOCK_MONOTONIC, start_ns)) {
        return 1;
    }
    struct timespec duration{};
    duration.tv_nsec = MINIOS_LAB_FS_TIMER_SHORT_NS;
    if (nanosleep(&duration, nullptr) != 0) {
        return 2;
    }
    if (!lab_timer_elapsed_ok(CLOCK_MONOTONIC, start_ns)) {
        return 3;
    }
    if (!read_clock_ns(CLOCK_MONOTONIC, start_ns)) {
        return 4;
    }
    if (clock_nanosleep(CLOCK_MONOTONIC, 0, &duration, nullptr) != 0) {
        return 5;
    }
    if (!lab_timer_elapsed_ok(CLOCK_MONOTONIC, start_ns)) {
        return 6;
    }
    struct timespec absolute{};
    if (!read_clock_ns(CLOCK_MONOTONIC, start_ns)) {
        return 7;
    }
    absolute.tv_sec = start_ns / MINIOS_LAB_FS_TIME_NS_PER_SECOND;
    absolute.tv_nsec = static_cast<long>((start_ns % MINIOS_LAB_FS_TIME_NS_PER_SECOND) + MINIOS_LAB_FS_TIMER_SHORT_NS);
    if (absolute.tv_nsec >= 1000000000L) {
        absolute.tv_sec += 1;
        absolute.tv_nsec -= 1000000000L;
    }
    if (clock_nanosleep(CLOCK_MONOTONIC, TIMER_ABSTIME, &absolute, nullptr) != 0) {
        return 8;
    }
    if (!lab_timer_elapsed_ok(CLOCK_MONOTONIC, start_ns)) {
        return 9;
    }
    struct timespec invalid{};
    invalid.tv_nsec = 1000000000L;
    errno = 0;
    if (nanosleep(&invalid, nullptr) != -1 || errno != EINVAL) {
        return 10;
    }
    if (clock_nanosleep(MINIOS_LAB_FS_TIMER_BAD_CLOCK, 0, &duration, nullptr) != EINVAL) {
        return 11;
    }
    const auto tfd = timerfd_create(CLOCK_MONOTONIC, TFD_NONBLOCK | TFD_CLOEXEC);
    if (tfd < 0) {
        return 13;
    }
    if ((fcntl(tfd, F_GETFD) & FD_CLOEXEC) == 0) {
        close(tfd);
        return 14;
    }
    if ((fcntl(tfd, F_GETFL) & O_NONBLOCK) == 0) {
        close(tfd);
        return 15;
    }
    struct itimerspec spec{};
    if (timerfd_gettime(tfd, &spec) != 0) {
        close(tfd);
        return 16;
    }
    if (spec.it_value.tv_sec != 0 || spec.it_value.tv_nsec != 0) {
        close(tfd);
        return 16;
    }
    uint64_t expirations = 0;
    errno = 0;
    if (read(tfd, &expirations, sizeof(expirations)) != -1 || errno != EAGAIN) {
        close(tfd);
        return 17;
    }
    spec.it_value.tv_nsec = MINIOS_LAB_FS_TIMER_SHORT_NS;
    if (timerfd_settime(tfd, 0, &spec, nullptr) != 0) {
        close(tfd);
        return 18;
    }
    if (timerfd_gettime(tfd, &spec) != 0) {
        close(tfd);
        return 19;
    }
    if (spec.it_value.tv_sec != 0) {
        close(tfd);
        return 19;
    }
    if (spec.it_value.tv_nsec <= 0) {
        close(tfd);
        return 19;
    }
    const auto epfd = epoll_create1(0);
    if (epfd < 0) {
        close(tfd);
        return 20;
    }
    struct epoll_event watch{};
    watch.events = EPOLLIN;
    watch.data.fd = tfd;
    if (epoll_ctl(epfd, EPOLL_CTL_ADD, tfd, &watch) != 0) {
        close(epfd);
        close(tfd);
        return 21;
    }
    struct epoll_event ready{};
    if (epoll_wait(epfd, &ready, 1, 1000) != 1) {
        close(epfd);
        close(tfd);
        return 22;
    }
    if ((ready.events & EPOLLIN) == 0) {
        close(epfd);
        close(tfd);
        return 22;
    }
    if (read(tfd, &expirations, sizeof(expirations)) != static_cast<ssize_t>(sizeof(expirations))) {
        close(epfd);
        close(tfd);
        return 23;
    }
    if (expirations < 1) {
        close(epfd);
        close(tfd);
        return 24;
    }
    uint32_t small = 0;
    errno = 0;
    if (read(tfd, &small, sizeof(small)) != -1 || errno != EINVAL) {
        close(epfd);
        close(tfd);
        return 25;
    }
    spec = {};
    spec.it_value.tv_nsec = MINIOS_LAB_FS_TIMER_PERIOD_NS;
    spec.it_interval.tv_nsec = MINIOS_LAB_FS_TIMER_PERIOD_NS;
    if (timerfd_settime(tfd, 0, &spec, nullptr) != 0) {
        close(epfd);
        close(tfd);
        return 26;
    }
    struct timespec wait{};
    wait.tv_nsec = MINIOS_LAB_FS_TIMER_WAIT_NS;
    if (nanosleep(&wait, nullptr) != 0) {
        close(epfd);
        close(tfd);
        return 27;
    }
    if (read(tfd, &expirations, sizeof(expirations)) != static_cast<ssize_t>(sizeof(expirations))) {
        close(epfd);
        close(tfd);
        return 28;
    }
    if (expirations < 2) {
        close(epfd);
        close(tfd);
        return 29;
    }
    spec = {};
    if (timerfd_settime(tfd, 0, &spec, nullptr) != 0) {
        close(epfd);
        close(tfd);
        return 30;
    }
    errno = 0;
    if (read(tfd, &expirations, sizeof(expirations)) != -1 || errno != EAGAIN) {
        close(epfd);
        close(tfd);
        return 31;
    }
    close(epfd);
    close(tfd);
    if (lab_timerfd_absolute_check(CLOCK_MONOTONIC) != 0) {
        return 32;
    }
    struct sigaction action{};
    struct sigaction old_action{};
    action.sa_sigaction = lab_timer_signal_handler;
    action.sa_flags = SA_SIGINFO;
    sigemptyset(&action.sa_mask);
    if (sigaction(SIGUSR1, &action, &old_action) != 0) {
        return 33;
    }
    struct sigevent event{};
    event.sigev_notify = SIGEV_SIGNAL;
    event.sigev_signo = SIGUSR1;
    event.sigev_value.sival_int = MINIOS_LAB_FS_TIMER_SIGNAL_VALUE;
    timer_t timer{};
    errno = 0;
    if (timer_create(MINIOS_LAB_FS_TIMER_BAD_CLOCK, &event, &timer) != -1 || errno != EINVAL) {
        sigaction(SIGUSR1, &old_action, nullptr);
        return 34;
    }
    if (timer_create(CLOCK_MONOTONIC, &event, &timer) != 0) {
        sigaction(SIGUSR1, &old_action, nullptr);
        return 35;
    }
    const auto timer_id = static_cast<int>(reinterpret_cast<intptr_t>(timer));
    g_lab_timer_signal_count = 0;
    g_lab_timer_signal_code = 0;
    g_lab_timer_signal_timer = 0;
    g_lab_timer_signal_value = 0;
    g_lab_timer_signal_overrun = -1;
    struct itimerspec timer_spec{};
    timer_spec.it_value.tv_nsec = MINIOS_LAB_FS_TIMER_SHORT_NS;
    if (timer_settime(timer, 0, &timer_spec, nullptr) != 0) {
        sigaction(SIGUSR1, &old_action, nullptr);
        return 36;
    }
    struct itimerspec current{};
    if (timer_gettime(timer, &current) != 0) {
        sigaction(SIGUSR1, &old_action, nullptr);
        return 37;
    }
    if (current.it_value.tv_sec != 0) {
        sigaction(SIGUSR1, &old_action, nullptr);
        return 37;
    }
    if (current.it_value.tv_nsec <= 0) {
        sigaction(SIGUSR1, &old_action, nullptr);
        return 37;
    }
    struct timespec poll_delay{};
    poll_delay.tv_nsec = 5000000L;
    for (int32_t attempt = 0; attempt < 200 && !g_lab_timer_signal_count; ++attempt) {
        (void)nanosleep(&poll_delay, nullptr);
    }
    if (!g_lab_timer_signal_count) {
        sigaction(SIGUSR1, &old_action, nullptr);
        return 38;
    }
    if (g_lab_timer_signal_code != MINIOS_LAB_FS_TIMER_SI_TIMER) {
        sigaction(SIGUSR1, &old_action, nullptr);
        return 39;
    }
    if (g_lab_timer_signal_timer != timer_id) {
        sigaction(SIGUSR1, &old_action, nullptr);
        return 40;
    }
    if (g_lab_timer_signal_value != MINIOS_LAB_FS_TIMER_SIGNAL_VALUE) {
        sigaction(SIGUSR1, &old_action, nullptr);
        return 41;
    }
    if (g_lab_timer_signal_overrun != 0) {
        sigaction(SIGUSR1, &old_action, nullptr);
        return 42;
    }
    if (timer_gettime(timer, &current) != 0) {
        sigaction(SIGUSR1, &old_action, nullptr);
        return 43;
    }
    if (current.it_value.tv_sec != 0 || current.it_value.tv_nsec != 0) {
        sigaction(SIGUSR1, &old_action, nullptr);
        return 43;
    }
    if (timer_getoverrun(timer) != 0) {
        sigaction(SIGUSR1, &old_action, nullptr);
        return 44;
    }
    if (timer_delete(timer) != 0) {
        sigaction(SIGUSR1, &old_action, nullptr);
        return 45;
    }
    if (timer_delete(timer) >= 0) {
        sigaction(SIGUSR1, &old_action, nullptr);
        return 46;
    }
    timer_spec = {};
    timer_spec.it_value.tv_nsec = -1;
    if (timer_create(CLOCK_MONOTONIC, &event, &timer) != 0) {
        sigaction(SIGUSR1, &old_action, nullptr);
        return 47;
    }
    errno = 0;
    if (timer_settime(timer, 0, &timer_spec, nullptr) != -1 || errno != EINVAL) {
        (void)timer_delete(timer);
        sigaction(SIGUSR1, &old_action, nullptr);
        return 48;
    }
    if (timer_delete(timer) != 0) {
        sigaction(SIGUSR1, &old_action, nullptr);
        return 49;
    }
    int64_t cpu_process_start = 0;
    int64_t cpu_thread_start = 0;
    if (!read_clock_ns(CLOCK_PROCESS_CPUTIME_ID, cpu_process_start) ||
        !read_clock_ns(CLOCK_THREAD_CPUTIME_ID, cpu_thread_start)) {
        (void)sigaction(SIGUSR1, &old_action, nullptr);
        return 51;
    }
    if (!lab_cpu_clock_reaches(CLOCK_PROCESS_CPUTIME_ID, cpu_process_start, MINIOS_LAB_FS_TIMER_CPU_ADVANCE_NS)) {
        (void)sigaction(SIGUSR1, &old_action, nullptr);
        return 52;
    }
    int64_t cpu_thread_after = 0;
    if (!read_clock_ns(CLOCK_THREAD_CPUTIME_ID, cpu_thread_after) ||
        cpu_thread_after - cpu_thread_start < MINIOS_LAB_FS_TIMER_CPU_THREAD_MIN_NS) {
        (void)sigaction(SIGUSR1, &old_action, nullptr);
        return 53;
    }
    struct sigevent cpu_event{};
    cpu_event.sigev_notify = SIGEV_SIGNAL;
    cpu_event.sigev_signo = SIGUSR1;
    cpu_event.sigev_value.sival_int = MINIOS_LAB_FS_TIMER_SIGNAL_VALUE;
    timer_t cpu_timer{};
    if (timer_create(CLOCK_PROCESS_CPUTIME_ID, &cpu_event, &cpu_timer) != 0) {
        (void)sigaction(SIGUSR1, &old_action, nullptr);
        return 54;
    }
    const auto cpu_timer_id = static_cast<int>(reinterpret_cast<intptr_t>(cpu_timer));
    g_lab_timer_signal_count = 0;
    g_lab_timer_signal_code = 0;
    g_lab_timer_signal_timer = 0;
    g_lab_timer_signal_value = 0;
    g_lab_timer_signal_overrun = -1;
    g_lab_timer_signal_tid = 0;
    struct itimerspec cpu_spec{};
    cpu_spec.it_value.tv_nsec = MINIOS_LAB_FS_TIMER_CPU_ARM_NS;
    if (timer_settime(cpu_timer, 0, &cpu_spec, nullptr) != 0) {
        (void)timer_delete(cpu_timer);
        (void)sigaction(SIGUSR1, &old_action, nullptr);
        return 55;
    }
    struct itimerspec cpu_current{};
    if (timer_gettime(cpu_timer, &cpu_current) != 0) {
        (void)timer_delete(cpu_timer);
        (void)sigaction(SIGUSR1, &old_action, nullptr);
        return 56;
    }
    if (cpu_current.it_value.tv_sec != 0 || cpu_current.it_value.tv_nsec <= 0) {
        (void)timer_delete(cpu_timer);
        (void)sigaction(SIGUSR1, &old_action, nullptr);
        return 56;
    }
    if (!lab_wait_timer_signal_spin()) {
        (void)timer_delete(cpu_timer);
        (void)sigaction(SIGUSR1, &old_action, nullptr);
        return 57;
    }
    if (g_lab_timer_signal_code != MINIOS_LAB_FS_TIMER_SI_TIMER || g_lab_timer_signal_timer != cpu_timer_id) {
        (void)timer_delete(cpu_timer);
        (void)sigaction(SIGUSR1, &old_action, nullptr);
        return 58;
    }
    if (g_lab_timer_signal_value != MINIOS_LAB_FS_TIMER_SIGNAL_VALUE || g_lab_timer_signal_overrun != 0) {
        (void)timer_delete(cpu_timer);
        (void)sigaction(SIGUSR1, &old_action, nullptr);
        return 58;
    }
    if (timer_delete(cpu_timer) != 0) {
        (void)sigaction(SIGUSR1, &old_action, nullptr);
        return 59;
    }
    if (timer_create(CLOCK_THREAD_CPUTIME_ID, &cpu_event, &cpu_timer) != 0) {
        (void)sigaction(SIGUSR1, &old_action, nullptr);
        return 60;
    }
    g_lab_timer_signal_count = 0;
    g_lab_timer_signal_code = 0;
    g_lab_timer_signal_timer = 0;
    g_lab_timer_signal_value = 0;
    g_lab_timer_signal_overrun = -1;
    if (timer_settime(cpu_timer, 0, &cpu_spec, nullptr) != 0) {
        (void)timer_delete(cpu_timer);
        (void)sigaction(SIGUSR1, &old_action, nullptr);
        return 61;
    }
    if (!lab_wait_timer_signal_spin()) {
        (void)timer_delete(cpu_timer);
        (void)sigaction(SIGUSR1, &old_action, nullptr);
        return 62;
    }
    if (g_lab_timer_signal_code != MINIOS_LAB_FS_TIMER_SI_TIMER ||
        g_lab_timer_signal_value != MINIOS_LAB_FS_TIMER_SIGNAL_VALUE) {
        (void)timer_delete(cpu_timer);
        (void)sigaction(SIGUSR1, &old_action, nullptr);
        return 63;
    }
    if (timer_delete(cpu_timer) != 0) {
        (void)sigaction(SIGUSR1, &old_action, nullptr);
        return 64;
    }
    errno = 0;
    const auto bad_cpu_tfd = timerfd_create(CLOCK_PROCESS_CPUTIME_ID, TFD_CLOEXEC);
    if (bad_cpu_tfd != -1 || errno != EINVAL) {
        if (bad_cpu_tfd >= 0) {
            close(bad_cpu_tfd);
        }
        (void)sigaction(SIGUSR1, &old_action, nullptr);
        return 65;
    }
    struct sigevent thread_event{};
    thread_event.sigev_notify = SIGEV_THREAD_ID;
    thread_event.sigev_signo = SIGUSR1;
    thread_event.sigev_value.sival_int = MINIOS_LAB_FS_TIMER_SIGNAL_VALUE;
    timer_t thread_timer{};
    thread_event.sigev_notify_thread_id = 0;
    errno = 0;
    if (timer_create(CLOCK_MONOTONIC, &thread_event, &thread_timer) != -1 || errno != EINVAL) {
        (void)sigaction(SIGUSR1, &old_action, nullptr);
        return 66;
    }
    thread_event.sigev_notify_thread_id = 0x7fffffff;
    errno = 0;
    if (timer_create(CLOCK_MONOTONIC, &thread_event, &thread_timer) != -1 || errno != EINVAL) {
        (void)sigaction(SIGUSR1, &old_action, nullptr);
        return 67;
    }
    int32_t tid_pipe[2]{};
    if (pipe(tid_pipe) != 0) {
        (void)sigaction(SIGUSR1, &old_action, nullptr);
        return 68;
    }
    const auto tid_child = fork();
    if (tid_child < 0) {
        close(tid_pipe[0]);
        close(tid_pipe[1]);
        (void)sigaction(SIGUSR1, &old_action, nullptr);
        return 69;
    }
    if (!tid_child) {
        close(tid_pipe[1]);
        char byte = 0;
        (void)read(tid_pipe[0], &byte, 1);
        _exit(0);
    }
    close(tid_pipe[0]);
    thread_event.sigev_notify_thread_id = static_cast<pid_t>(tid_child);
    errno = 0;
    if (timer_create(CLOCK_MONOTONIC, &thread_event, &thread_timer) != -1 || errno != EINVAL) {
        kill(tid_child, SIGKILL);
        int32_t child_status = 0;
        (void)waitpid(tid_child, &child_status, 0);
        close(tid_pipe[1]);
        (void)sigaction(SIGUSR1, &old_action, nullptr);
        return 70;
    }
    kill(tid_child, SIGKILL);
    int32_t tid_status = 0;
    if (waitpid(tid_child, &tid_status, 0) != tid_child) {
        close(tid_pipe[1]);
        (void)sigaction(SIGUSR1, &old_action, nullptr);
        return 71;
    }
    close(tid_pipe[1]);
    thread_event.sigev_notify_thread_id = static_cast<pid_t>(syscall(SYS_gettid));
    if (timer_create(CLOCK_MONOTONIC, &thread_event, &thread_timer) != 0) {
        (void)sigaction(SIGUSR1, &old_action, nullptr);
        return 72;
    }
    const auto thread_timer_id = static_cast<int>(reinterpret_cast<intptr_t>(thread_timer));
    g_lab_timer_signal_count = 0;
    g_lab_timer_signal_code = 0;
    g_lab_timer_signal_timer = 0;
    g_lab_timer_signal_value = 0;
    g_lab_timer_signal_overrun = -1;
    g_lab_timer_signal_tid = 0;
    cpu_spec = {};
    cpu_spec.it_value.tv_nsec = MINIOS_LAB_FS_TIMER_SHORT_NS;
    if (timer_settime(thread_timer, 0, &cpu_spec, nullptr) != 0) {
        (void)timer_delete(thread_timer);
        (void)sigaction(SIGUSR1, &old_action, nullptr);
        return 73;
    }
    for (int32_t attempt = 0; attempt < 200 && !g_lab_timer_signal_count; ++attempt) {
        (void)nanosleep(&poll_delay, nullptr);
    }
    if (!g_lab_timer_signal_count) {
        (void)timer_delete(thread_timer);
        (void)sigaction(SIGUSR1, &old_action, nullptr);
        return 74;
    }
    if (g_lab_timer_signal_code != MINIOS_LAB_FS_TIMER_SI_TIMER || g_lab_timer_signal_timer != thread_timer_id) {
        (void)timer_delete(thread_timer);
        (void)sigaction(SIGUSR1, &old_action, nullptr);
        return 74;
    }
    if (g_lab_timer_signal_value != MINIOS_LAB_FS_TIMER_SIGNAL_VALUE) {
        (void)timer_delete(thread_timer);
        (void)sigaction(SIGUSR1, &old_action, nullptr);
        return 74;
    }
    if (timer_delete(thread_timer) != 0) {
        (void)sigaction(SIGUSR1, &old_action, nullptr);
        return 75;
    }
    int32_t worker_tid = 0;
    g_lab_timer_worker_stop = 0;
    pthread_t timer_worker{};
    if (pthread_create(&timer_worker, nullptr, lab_timer_worker, &worker_tid) != 0) {
        (void)sigaction(SIGUSR1, &old_action, nullptr);
        return 76;
    }
    for (int32_t attempt = 0; attempt < 200 && !worker_tid; ++attempt) {
        (void)nanosleep(&poll_delay, nullptr);
    }
    if (!worker_tid) {
        g_lab_timer_worker_stop = 1;
        (void)pthread_join(timer_worker, nullptr);
        (void)sigaction(SIGUSR1, &old_action, nullptr);
        return 77;
    }
    thread_event.sigev_notify_thread_id = static_cast<pid_t>(worker_tid);
    if (timer_create(CLOCK_MONOTONIC, &thread_event, &thread_timer) != 0) {
        g_lab_timer_worker_stop = 1;
        (void)pthread_join(timer_worker, nullptr);
        (void)sigaction(SIGUSR1, &old_action, nullptr);
        return 78;
    }
    const auto worker_timer_id = static_cast<int>(reinterpret_cast<intptr_t>(thread_timer));
    g_lab_timer_signal_count = 0;
    g_lab_timer_signal_code = 0;
    g_lab_timer_signal_timer = 0;
    g_lab_timer_signal_value = 0;
    g_lab_timer_signal_overrun = -1;
    g_lab_timer_signal_tid = 0;
    cpu_spec = {};
    cpu_spec.it_value.tv_nsec = MINIOS_LAB_FS_TIMER_SHORT_NS;
    if (timer_settime(thread_timer, 0, &cpu_spec, nullptr) != 0) {
        (void)timer_delete(thread_timer);
        g_lab_timer_worker_stop = 1;
        (void)pthread_join(timer_worker, nullptr);
        (void)sigaction(SIGUSR1, &old_action, nullptr);
        return 79;
    }
    for (int32_t attempt = 0; attempt < 200 && !g_lab_timer_signal_count; ++attempt) {
        (void)nanosleep(&poll_delay, nullptr);
    }
    if (!g_lab_timer_signal_count) {
        (void)timer_delete(thread_timer);
        g_lab_timer_worker_stop = 1;
        (void)pthread_join(timer_worker, nullptr);
        (void)sigaction(SIGUSR1, &old_action, nullptr);
        return 80;
    }
    if (g_lab_timer_signal_code != MINIOS_LAB_FS_TIMER_SI_TIMER || g_lab_timer_signal_timer != worker_timer_id) {
        (void)timer_delete(thread_timer);
        g_lab_timer_worker_stop = 1;
        (void)pthread_join(timer_worker, nullptr);
        (void)sigaction(SIGUSR1, &old_action, nullptr);
        return 80;
    }
    if (g_lab_timer_signal_value != MINIOS_LAB_FS_TIMER_SIGNAL_VALUE) {
        (void)timer_delete(thread_timer);
        g_lab_timer_worker_stop = 1;
        (void)pthread_join(timer_worker, nullptr);
        (void)sigaction(SIGUSR1, &old_action, nullptr);
        return 80;
    }
    if (g_lab_timer_signal_tid != static_cast<sig_atomic_t>(worker_tid)) {
        (void)timer_delete(thread_timer);
        g_lab_timer_worker_stop = 1;
        (void)pthread_join(timer_worker, nullptr);
        (void)sigaction(SIGUSR1, &old_action, nullptr);
        return 80;
    }
    if (timer_delete(thread_timer) != 0) {
        g_lab_timer_worker_stop = 1;
        (void)pthread_join(timer_worker, nullptr);
        (void)sigaction(SIGUSR1, &old_action, nullptr);
        return 81;
    }
    g_lab_timer_worker_stop = 1;
    if (pthread_join(timer_worker, nullptr) != 0) {
        (void)sigaction(SIGUSR1, &old_action, nullptr);
        return 82;
    }
    const auto cancel_result = lab_timerfd_cancel_check();
    if (cancel_result != 0) {
        (void)sigaction(SIGUSR1, &old_action, nullptr);
        return 83 + cancel_result;
    }
    if (sigaction(SIGUSR1, &old_action, nullptr) != 0) {
        return 50;
    }
    return 0;
}

int32_t time_namespace_grandchild(const char* expected_time, int64_t base_real, int64_t base_mono, int64_t base_boot) {
    char current[64]{};
    char children[64]{};
    if (!readlink_text("/proc/self/ns/time", current, sizeof(current))) {
        return 1;
    }
    if (!readlink_text("/proc/self/ns/time_for_children", children, sizeof(children))) {
        return 2;
    }
    if (strcmp(current, expected_time) != 0 || strcmp(children, expected_time) != 0) {
        return 3;
    }
    char buffer[512]{};
    size_t length = 0;
    if (!read_status_text("/proc/self/timens_offsets", buffer, sizeof(buffer), length)) {
        return 4;
    }
    if (!time_offsets_text_matches(buffer)) {
        return 5;
    }
    memset(buffer, 0, sizeof(buffer));
    if (!read_status_text("/proc/uptime", buffer, sizeof(buffer), length)) {
        return 7;
    }
    uint64_t uptime = 0;
    if (!parse_uptime_seconds(buffer, uptime)) {
        return 8;
    }
    if (uptime < 1900000) {
        return 8;
    }
    int64_t real = 0;
    int64_t mono = 0;
    int64_t boot = 0;
    if (!read_clock_ns(CLOCK_REALTIME, real)) {
        return 9;
    }
    if (!read_clock_ns(CLOCK_MONOTONIC, mono)) {
        return 9;
    }
    if (!read_clock_ns(CLOCK_BOOTTIME, boot)) {
        return 9;
    }
    if (real < base_real || real > base_real + MINIOS_LAB_FS_TIME_TEST_TOLERANCE_NS) {
        return 10;
    }
    const auto mono_offset = MINIOS_LAB_FS_TIME_MONO_OFFSET_SECONDS * MINIOS_LAB_FS_TIME_NS_PER_SECOND +
                             MINIOS_LAB_FS_TIME_MONO_OFFSET_NANOSECONDS;
    const auto boot_offset = MINIOS_LAB_FS_TIME_BOOT_OFFSET_SECONDS * MINIOS_LAB_FS_TIME_NS_PER_SECOND;
    if (mono < base_mono + mono_offset || mono > base_mono + mono_offset + MINIOS_LAB_FS_TIME_TEST_TOLERANCE_NS) {
        return 11;
    }
    if (boot < base_boot + boot_offset || boot > base_boot + boot_offset + MINIOS_LAB_FS_TIME_TEST_TOLERANCE_NS) {
        return 12;
    }
    return 0;
}

int32_t time_namespace_child() {
    if (!directory_has_entry("/proc/self/ns", "time") || !directory_has_entry("/proc/self/ns", "time_for_children")) {
        return 1;
    }
    char root_time[64]{};
    char root_children[64]{};
    if (!readlink_text("/proc/self/ns/time", root_time, sizeof(root_time))) {
        return 2;
    }
    if (!readlink_text("/proc/self/ns/time_for_children", root_children, sizeof(root_children))) {
        return 2;
    }
    if (!valid_time_ns_link(root_time) || !valid_time_ns_link(root_children)) {
        return 3;
    }
    if (strcmp(root_time, root_children) != 0) {
        return 4;
    }
    const auto regular_fd = open(MINIOS_LAB_FS_USERNS_OWNED_PATH, O_RDONLY);
    if (regular_fd < 0) {
        return 5;
    }
    if (syscall(SYS_setns, regular_fd, MINIOS_LAB_FS_USERNS_NEWTIME_FLAG) != -1 || errno != EINVAL) {
        close(regular_fd);
        return 6;
    }
    close(regular_fd);
    int64_t base_real = 0;
    int64_t base_mono = 0;
    int64_t base_boot = 0;
    if (!read_clock_ns(CLOCK_REALTIME, base_real)) {
        return 7;
    }
    if (!read_clock_ns(CLOCK_MONOTONIC, base_mono)) {
        return 7;
    }
    if (!read_clock_ns(CLOCK_BOOTTIME, base_boot)) {
        return 7;
    }
    if (syscall(SYS_unshare, MINIOS_LAB_FS_USERNS_NEWTIME_FLAG) != 0) {
        return 8;
    }
    char current_time[64]{};
    char child_time[64]{};
    if (!readlink_text("/proc/self/ns/time", current_time, sizeof(current_time))) {
        return 9;
    }
    if (!readlink_text("/proc/self/ns/time_for_children", child_time, sizeof(child_time))) {
        return 9;
    }
    if (strcmp(current_time, root_time) != 0) {
        return 10;
    }
    if (!valid_time_ns_link(child_time) || strcmp(child_time, root_children) == 0) {
        return 11;
    }
    if (!write_text_to_path_errno("/proc/self/timens_offsets", "monotonic 1 1000000000\n", EINVAL)) {
        return 12;
    }
    if (!write_text_to_path_errno("/proc/self/timens_offsets", "bogus 1 0\n", EINVAL)) {
        return 13;
    }
    if (!write_text_to_path_errno("/proc/self/timens_offsets", "monotonic -100000000 0\n", ERANGE)) {
        return 14;
    }
    if (!write_text_to_path("/proc/self/timens_offsets", "monotonic 1000000 500000000\nboottime 2000000 0\n")) {
        return 15;
    }
    char buffer[512]{};
    size_t length = 0;
    if (!read_status_text("/proc/self/timens_offsets", buffer, sizeof(buffer), length)) {
        return 16;
    }
    if (!time_offsets_text_matches(buffer)) {
        return 17;
    }
    const auto grandchild = fork();
    if (grandchild < 0) {
        return 19;
    }
    if (!grandchild) {
        _exit(time_namespace_grandchild(child_time, base_real, base_mono, base_boot));
    }
    int32_t status = 0;
    if (waitpid(grandchild, &status, 0) != grandchild) {
        return 20;
    }
    if (!WIFEXITED(status) || WEXITSTATUS(status) != 0) {
        return 21;
    }
    if (!write_text_to_path_errno("/proc/self/timens_offsets", "monotonic 1 0\n", EACCES)) {
        return 22;
    }
    const auto child_fd = open("/proc/self/ns/time_for_children", O_RDONLY);
    if (child_fd < 0) {
        return 23;
    }
    if (syscall(SYS_setns, child_fd, MINIOS_LAB_FS_USERNS_NEWTIME_FLAG) != 0) {
        close(child_fd);
        return 24;
    }
    if (!readlink_text("/proc/self/ns/time", current_time, sizeof(current_time))) {
        close(child_fd);
        return 25;
    }
    if (!readlink_text("/proc/self/ns/time_for_children", child_time, sizeof(child_time))) {
        close(child_fd);
        return 25;
    }
    if (strcmp(current_time, child_time) != 0 || strcmp(current_time, root_time) == 0) {
        close(child_fd);
        return 26;
    }
    int64_t mono = 0;
    int64_t boot = 0;
    if (!read_clock_ns(CLOCK_MONOTONIC, mono) || !read_clock_ns(CLOCK_BOOTTIME, boot)) {
        close(child_fd);
        return 27;
    }
    const auto mono_offset = MINIOS_LAB_FS_TIME_MONO_OFFSET_SECONDS * MINIOS_LAB_FS_TIME_NS_PER_SECOND +
                             MINIOS_LAB_FS_TIME_MONO_OFFSET_NANOSECONDS;
    const auto boot_offset = MINIOS_LAB_FS_TIME_BOOT_OFFSET_SECONDS * MINIOS_LAB_FS_TIME_NS_PER_SECOND;
    if (mono < base_mono + mono_offset || mono > base_mono + mono_offset + MINIOS_LAB_FS_TIME_TEST_TOLERANCE_NS) {
        close(child_fd);
        return 28;
    }
    if (boot < base_boot + boot_offset || boot > base_boot + boot_offset + MINIOS_LAB_FS_TIME_TEST_TOLERANCE_NS) {
        close(child_fd);
        return 29;
    }
    close(child_fd);
    int64_t nanosleep_start = 0;
    if (!read_clock_ns(CLOCK_MONOTONIC, nanosleep_start)) {
        return 30;
    }
    struct timespec absolute_sleep{};
    absolute_sleep.tv_sec = nanosleep_start / MINIOS_LAB_FS_TIME_NS_PER_SECOND;
    absolute_sleep.tv_nsec =
        static_cast<long>((nanosleep_start % MINIOS_LAB_FS_TIME_NS_PER_SECOND) + MINIOS_LAB_FS_TIMER_SHORT_NS);
    if (absolute_sleep.tv_nsec >= 1000000000L) {
        absolute_sleep.tv_sec += 1;
        absolute_sleep.tv_nsec -= 1000000000L;
    }
    if (clock_nanosleep(CLOCK_MONOTONIC, TIMER_ABSTIME, &absolute_sleep, nullptr) != 0) {
        return 31;
    }
    if (!lab_timer_elapsed_ok(CLOCK_MONOTONIC, nanosleep_start)) {
        return 32;
    }
    const auto timerfd_result = lab_timerfd_absolute_check(CLOCK_MONOTONIC);
    if (timerfd_result) {
        return 40 + timerfd_result;
    }
    return 0;
}

int32_t run_time_namespace_setns() {
    char root_time[64]{};
    char root_children[64]{};
    if (!readlink_text("/proc/self/ns/time", root_time, sizeof(root_time)) ||
        !readlink_text("/proc/self/ns/time_for_children", root_children, sizeof(root_children))) {
        return 1;
    }
    if (!valid_time_ns_link(root_time) || !valid_time_ns_link(root_children)) {
        return 2;
    }
    if (strcmp(root_time, root_children) != 0) {
        return 3;
    }
    const auto child = fork();
    if (child < 0) {
        return 4;
    }
    if (!child) {
        _exit(time_namespace_child());
    }
    int32_t status = 0;
    if (waitpid(child, &status, 0) != child) {
        return 5;
    }
    if (!WIFEXITED(status) || WEXITSTATUS(status) != 0) {
        return 100 + (WIFEXITED(status) ? WEXITSTATUS(status) : 100);
    }
    char after_time[64]{};
    char after_children[64]{};
    if (!readlink_text("/proc/self/ns/time", after_time, sizeof(after_time))) {
        return 6;
    }
    if (!readlink_text("/proc/self/ns/time_for_children", after_children, sizeof(after_children))) {
        return 6;
    }
    if (strcmp(after_time, root_time) != 0 || strcmp(after_children, root_children) != 0) {
        return 7;
    }
    return 0;
}

int32_t cgroup_namespace_grandchild(const char* expected_link) {
    char link[64]{};
    if (!readlink_text("/proc/self/ns/cgroup", link, sizeof(link))) {
        return 1;
    }
    if (strcmp(link, expected_link) != 0) {
        return 2;
    }
    return cgroup_view_ok() ? 0 : 4;
}

int32_t cgroup_namespace_child() {
    if (!directory_has_entry("/proc/self/ns", "cgroup") || !directory_has_entry("/proc/self", "cgroup")) {
        return 1;
    }
    char root_ns[64]{};
    if (!readlink_text("/proc/self/ns/cgroup", root_ns, sizeof(root_ns))) {
        return 2;
    }
    if (!valid_cgroup_ns_link(root_ns)) {
        return 3;
    }
    if (!cgroup_view_ok()) {
        return 5;
    }
    const auto root_fd = open("/proc/self/ns/cgroup", O_RDONLY);
    if (root_fd < 0) {
        return 6;
    }
    const auto regular_fd = open(MINIOS_LAB_FS_USERNS_OWNED_PATH, O_RDONLY);
    if (regular_fd < 0) {
        close(root_fd);
        return 7;
    }
    if (syscall(SYS_setns, regular_fd, MINIOS_LAB_FS_USERNS_NEWCGROUP_FLAG) != -1 || errno != EINVAL) {
        close(root_fd);
        close(regular_fd);
        return 8;
    }
    close(regular_fd);
    if (syscall(SYS_unshare, MINIOS_LAB_FS_USERNS_NEWCGROUP_FLAG) != 0) {
        close(root_fd);
        return 9;
    }
    char unshared_ns[64]{};
    if (!readlink_text("/proc/self/ns/cgroup", unshared_ns, sizeof(unshared_ns))) {
        close(root_fd);
        return 10;
    }
    if (!valid_cgroup_ns_link(unshared_ns) || strcmp(unshared_ns, root_ns) == 0) {
        close(root_fd);
        return 11;
    }
    const auto unshared_fd = open("/proc/self/ns/cgroup", O_RDONLY);
    if (unshared_fd < 0) {
        close(root_fd);
        return 12;
    }
    if (!cgroup_view_ok()) {
        close(root_fd);
        close(unshared_fd);
        return 14;
    }
    const auto grandchild = fork();
    if (grandchild < 0) {
        close(root_fd);
        close(unshared_fd);
        return 15;
    }
    if (!grandchild) {
        _exit(cgroup_namespace_grandchild(unshared_ns));
    }
    int32_t status = 0;
    if (waitpid(grandchild, &status, 0) != grandchild) {
        close(root_fd);
        close(unshared_fd);
        return 16;
    }
    if (!WIFEXITED(status) || WEXITSTATUS(status) != 0) {
        close(root_fd);
        close(unshared_fd);
        return 17;
    }
    if (syscall(SYS_setns, root_fd, MINIOS_LAB_FS_USERNS_NEWCGROUP_FLAG) != 0) {
        close(root_fd);
        close(unshared_fd);
        return 18;
    }
    char restored_ns[64]{};
    if (!readlink_text("/proc/self/ns/cgroup", restored_ns, sizeof(restored_ns))) {
        close(root_fd);
        close(unshared_fd);
        return 19;
    }
    if (strcmp(restored_ns, root_ns) != 0) {
        close(root_fd);
        close(unshared_fd);
        return 20;
    }
    if (syscall(SYS_setns, unshared_fd, MINIOS_LAB_FS_USERNS_NEWCGROUP_FLAG) != 0) {
        close(root_fd);
        close(unshared_fd);
        return 21;
    }
    if (!readlink_text("/proc/self/ns/cgroup", restored_ns, sizeof(restored_ns))) {
        close(root_fd);
        close(unshared_fd);
        return 22;
    }
    if (strcmp(restored_ns, unshared_ns) != 0) {
        close(root_fd);
        close(unshared_fd);
        return 23;
    }
    close(root_fd);
    close(unshared_fd);
    return 0;
}

int32_t run_cgroup_namespace_setns() {
    char root_ns[64]{};
    if (!readlink_text("/proc/self/ns/cgroup", root_ns, sizeof(root_ns))) {
        return 1;
    }
    if (!valid_cgroup_ns_link(root_ns)) {
        return 2;
    }
    if (!cgroup_view_ok()) {
        return 4;
    }
    const auto child = fork();
    if (child < 0) {
        return 5;
    }
    if (!child) {
        _exit(cgroup_namespace_child());
    }
    int32_t status = 0;
    if (waitpid(child, &status, 0) != child) {
        return 6;
    }
    if (!WIFEXITED(status) || WEXITSTATUS(status) != 0) {
        return 100 + (WIFEXITED(status) ? WEXITSTATUS(status) : 100);
    }
    char after_ns[64]{};
    if (!readlink_text("/proc/self/ns/cgroup", after_ns, sizeof(after_ns))) {
        return 7;
    }
    if (strcmp(after_ns, root_ns) != 0) {
        return 8;
    }
    return 0;
}

int32_t userns_combined_clone_child(int ready_fd, int go_fd, int up_fd, int finish_fd) {
    if (!pipe_write_byte(ready_fd)) {
        return 1;
    }
    if (!pipe_read_byte(go_fd)) {
        return 2;
    }
    if (!userns_ids_equal(3000)) {
        return 3;
    }
    char status[2048]{};
    size_t status_length = 0;
    if (!read_status_text("/proc/self/status", status, sizeof(status), status_length)) {
        return 4;
    }
    if (!status_capability_equals(status, "CapEff:", MINIOS_LAB_FS_USERNS_CAP_FULL)) {
        return 5;
    }
    LabNamespaceLinks links{};
    if (!read_namespace_links(links)) {
        return 6;
    }
    if (!clone_namespace_links_valid(links)) {
        return 7;
    }
    if (getpid() != 1 || getppid() != 0) {
        return 8;
    }
    if (syscall(SYS_mount, "none", MINIOS_LAB_FS_USERNS_COMBINED_MOUNT_DIR, "tmpfs", 0, "") != 0) {
        return 9;
    }
    const auto file = open(MINIOS_LAB_FS_USERNS_COMBINED_MOUNT_FILE, O_CREAT | O_RDWR | O_TRUNC, 0600);
    if (file < 0) {
        return 10;
    }
    const auto written = write_text(file, MINIOS_LAB_FS_USERNS_COMBINED_TEXT);
    close(file);
    if (!written) {
        return 11;
    }
    const auto hostname_length = strlen(MINIOS_LAB_FS_USERNS_COMBINED_HOSTNAME);
    if (syscall(SYS_sethostname, MINIOS_LAB_FS_USERNS_COMBINED_HOSTNAME, hostname_length) != 0) {
        return 12;
    }
    if (!pipe_write_byte(up_fd)) {
        return 13;
    }
    if (!pipe_read_byte(finish_fd)) {
        return 14;
    }
    char text[64]{};
    size_t text_length = 0;
    if (!read_status_text(MINIOS_LAB_FS_USERNS_COMBINED_MOUNT_FILE, text, sizeof(text), text_length)) {
        return 15;
    }
    if (strcmp(text, MINIOS_LAB_FS_USERNS_COMBINED_TEXT) != 0) {
        return 16;
    }
    char hostname[65]{};
    if (gethostname(hostname, sizeof(hostname)) != 0) {
        return 17;
    }
    return strcmp(hostname, MINIOS_LAB_FS_USERNS_COMBINED_HOSTNAME) == 0 ? 0 : 18;
}

int32_t run_userns_combined_clone() {
    (void)mkdir(MINIOS_LAB_FS_USERNS_COMBINED_MOUNT_DIR, 0755);
    LabNamespaceLinks parent_before{};
    if (!read_namespace_links(parent_before)) {
        return 1;
    }
    char root_hostname[65]{};
    if (gethostname(root_hostname, sizeof(root_hostname)) != 0) {
        return 2;
    }
    int ready[2]{};
    int go[2]{};
    int up[2]{};
    int finish[2]{};
    if (pipe(ready) != 0) {
        return 3;
    }
    if (pipe(go) != 0) {
        return 3;
    }
    if (pipe(up) != 0) {
        return 3;
    }
    if (pipe(finish) != 0) {
        return 3;
    }
    const auto flags = MINIOS_LAB_FS_USERNS_NEWUSER_FLAG | MINIOS_LAB_FS_USERNS_NEWNS_FLAG |
                       MINIOS_LAB_FS_USERNS_NEWUTS_FLAG | MINIOS_LAB_FS_USERNS_NEWIPC_FLAG |
                       MINIOS_LAB_FS_USERNS_NEWNET_FLAG | MINIOS_LAB_FS_USERNS_NEWPID_FLAG |
                       MINIOS_LAB_FS_USERNS_NEWCGROUP_FLAG | MINIOS_LAB_FS_USERNS_SIGCHLD_FLAG;
    const auto cloned = syscall(SYS_clone, flags, 0, 0, 0, 0);
    if (cloned < 0) {
        return 4;
    }
    if (!cloned) {
        close(ready[0]);
        close(go[1]);
        close(up[0]);
        close(finish[1]);
        _exit(userns_combined_clone_child(ready[1], go[0], up[1], finish[0]));
    }
    close(ready[1]);
    close(go[0]);
    close(up[1]);
    close(finish[0]);
    int32_t result = 0;
    if (!pipe_read_byte(ready[0])) {
        result = 5;
    }
    if (!result) {
        char uid_path[64]{};
        char gid_path[64]{};
        if (!format_pid_subpath(uid_path, sizeof(uid_path), static_cast<uint32_t>(cloned), "/uid_map")) {
            result = 6;
        } else if (!format_pid_subpath(gid_path, sizeof(gid_path), static_cast<uint32_t>(cloned), "/gid_map")) {
            result = 6;
        } else if (!write_text_to_path(uid_path, "3000 0 1\n")) {
            result = 7;
        } else if (!write_text_to_path(gid_path, "3000 0 1\n")) {
            result = 8;
        }
    }
    (void)pipe_write_byte(go[1]);
    if (!result && !pipe_read_byte(up[0])) {
        result = 9;
    }
    if (!result) {
        if (open(MINIOS_LAB_FS_USERNS_COMBINED_MOUNT_FILE, O_RDONLY) != -1 || errno != ENOENT) {
            result = 10;
        }
    }
    if (!result) {
        char hostname[65]{};
        if (gethostname(hostname, sizeof(hostname)) != 0 || strcmp(hostname, root_hostname) != 0) {
            result = 11;
        }
    }
    if (!result) {
        LabNamespaceLinks parent_after{};
        if (!read_namespace_links(parent_after) || !namespace_links_equal(parent_before, parent_after)) {
            result = 12;
        }
    }
    (void)pipe_write_byte(finish[1]);
    close(ready[0]);
    close(go[1]);
    close(up[0]);
    close(finish[1]);
    int32_t status = 0;
    if (waitpid(static_cast<pid_t>(cloned), &status, 0) != static_cast<pid_t>(cloned)) {
        result = result ? result : 13;
    } else if (!WIFEXITED(status) || WEXITSTATUS(status) != 0) {
        result = result ? result : 14;
    }
    (void)rmdir(MINIOS_LAB_FS_USERNS_COMBINED_MOUNT_DIR);
    return result;
}

int32_t userns_combined_unshare_child(int ready_fd, int go_fd) {
    const auto flags = MINIOS_LAB_FS_USERNS_NEWUSER_FLAG | MINIOS_LAB_FS_USERNS_NEWNS_FLAG |
                       MINIOS_LAB_FS_USERNS_NEWUTS_FLAG | MINIOS_LAB_FS_USERNS_NEWIPC_FLAG |
                       MINIOS_LAB_FS_USERNS_NEWNET_FLAG | MINIOS_LAB_FS_USERNS_NEWPID_FLAG |
                       MINIOS_LAB_FS_USERNS_NEWTIME_FLAG | MINIOS_LAB_FS_USERNS_NEWCGROUP_FLAG;
    if (syscall(SYS_unshare, flags) != 0) {
        return 1;
    }
    if (!pipe_write_byte(ready_fd)) {
        return 2;
    }
    if (!pipe_read_byte(go_fd)) {
        return 3;
    }
    if (!userns_ids_equal(4000)) {
        return 4;
    }
    LabNamespaceLinks links{};
    if (!read_namespace_links(links)) {
        return 5;
    }
    if (!valid_user_ns_link(links.user) || !valid_mnt_ns_link(links.mnt)) {
        return 6;
    }
    if (!valid_uts_ns_link(links.uts) || !valid_ipc_ns_link(links.ipc)) {
        return 6;
    }
    if (!valid_net_ns_link(links.net) || !valid_cgroup_ns_link(links.cgroup)) {
        return 7;
    }
    if (strcmp(links.user, MINIOS_LAB_FS_USERNS_ROOT_USER_LINK) == 0) {
        return 8;
    }
    if (strcmp(links.mnt, MINIOS_LAB_FS_USERNS_ROOT_MNT_LINK) == 0) {
        return 9;
    }
    if (strcmp(links.uts, MINIOS_LAB_FS_USERNS_ROOT_UTS_LINK) == 0) {
        return 10;
    }
    if (strcmp(links.ipc, MINIOS_LAB_FS_USERNS_ROOT_IPC_LINK) == 0) {
        return 11;
    }
    if (strcmp(links.net, MINIOS_LAB_FS_USERNS_ROOT_NET_LINK) == 0) {
        return 12;
    }
    if (strcmp(links.cgroup, MINIOS_LAB_FS_USERNS_ROOT_CGROUP_LINK) == 0) {
        return 13;
    }
    if (strcmp(links.pid, MINIOS_LAB_FS_USERNS_ROOT_PID_LINK) != 0) {
        return 14;
    }
    if (strcmp(links.time, MINIOS_LAB_FS_USERNS_ROOT_TIME_LINK) != 0) {
        return 15;
    }
    char time_children[64]{};
    if (!readlink_text("/proc/self/ns/time_for_children", time_children, sizeof(time_children))) {
        return 16;
    }
    if (!valid_time_ns_link(time_children) || strcmp(time_children, MINIOS_LAB_FS_USERNS_ROOT_TIME_LINK) == 0) {
        return 17;
    }
    const auto grandchild = fork();
    if (grandchild < 0) {
        return 18;
    }
    if (!grandchild) {
        if (getpid() != 1 || getppid() != 0) {
            _exit(1);
        }
        LabNamespaceLinks child_links{};
        if (!read_namespace_links(child_links)) {
            _exit(2);
        }
        if (!valid_pid_ns_link(child_links.pid)) {
            _exit(3);
        }
        if (strcmp(child_links.pid, MINIOS_LAB_FS_USERNS_ROOT_PID_LINK) == 0) {
            _exit(4);
        }
        if (strcmp(child_links.user, links.user) != 0 || strcmp(child_links.mnt, links.mnt) != 0) {
            _exit(5);
        }
        if (strcmp(child_links.uts, links.uts) != 0 || strcmp(child_links.ipc, links.ipc) != 0) {
            _exit(6);
        }
        if (strcmp(child_links.net, links.net) != 0 || strcmp(child_links.cgroup, links.cgroup) != 0) {
            _exit(7);
        }
        if (strcmp(child_links.time, time_children) != 0) {
            _exit(8);
        }
        if (!userns_ids_equal(4000)) {
            _exit(9);
        }
        _exit(0);
    }
    int32_t status = 0;
    if (waitpid(grandchild, &status, 0) != grandchild) {
        return 19;
    }
    if (!WIFEXITED(status) || WEXITSTATUS(status) != 0) {
        return 20;
    }
    return 0;
}

int32_t run_userns_combined_unshare() {
    LabNamespaceLinks before{};
    if (!read_namespace_links(before)) {
        return 1;
    }
    int ready[2]{};
    int go[2]{};
    if (pipe(ready) != 0 || pipe(go) != 0) {
        return 2;
    }
    const auto child = fork();
    if (child < 0) {
        return 3;
    }
    if (!child) {
        close(ready[0]);
        close(go[1]);
        _exit(userns_combined_unshare_child(ready[1], go[0]));
    }
    close(ready[1]);
    close(go[0]);
    int32_t result = 0;
    if (!pipe_read_byte(ready[0])) {
        result = 4;
    }
    if (!result) {
        char uid_path[64]{};
        char gid_path[64]{};
        if (!format_pid_subpath(uid_path, sizeof(uid_path), static_cast<uint32_t>(child), "/uid_map")) {
            result = 5;
        } else if (!format_pid_subpath(gid_path, sizeof(gid_path), static_cast<uint32_t>(child), "/gid_map")) {
            result = 5;
        } else if (!write_text_to_path(uid_path, "4000 0 1\n")) {
            result = 6;
        } else if (!write_text_to_path(gid_path, "4000 0 1\n")) {
            result = 7;
        }
    }
    (void)pipe_write_byte(go[1]);
    close(ready[0]);
    close(go[1]);
    int32_t status = 0;
    if (waitpid(child, &status, 0) != child) {
        result = result ? result : 8;
    } else if (!WIFEXITED(status) || WEXITSTATUS(status) != 0) {
        result = result ? result : 9;
    }
    if (!result) {
        LabNamespaceLinks after{};
        if (!read_namespace_links(after) || !namespace_links_equal(before, after)) {
            result = 10;
        }
    }
    return result;
}

int32_t run_userns_fs_exec(const char* path, uint32_t uid, const char* mode) {
    const auto child = fork();
    if (child < 0) {
        return -1;
    }
    if (!child) {
        if (setgroups(0, nullptr) != 0) {
            _exit(1);
        }
        if (setresgid(uid, uid, uid) != 0) {
            _exit(2);
        }
        if (setresuid(uid, uid, uid) != 0) {
            _exit(3);
        }
        const char* const args[] = {path, "filecapschild", mode, nullptr};
        const char* const env[] = {nullptr};
        execve(path, const_cast<char* const*>(args), const_cast<char* const*>(env));
        _exit(4);
    }
    int32_t status = 0;
    if (waitpid(child, &status, 0) != child) {
        return -2;
    }
    if (!WIFEXITED(status)) {
        return -3;
    }
    return WEXITSTATUS(status);
}

bool overlay_mount_tmpfs(const char* target) {
    return syscall(SYS_mount, "none", target, "tmpfs", 0, "") == 0;
}

bool overlay_write_new_file(const char* path, uint32_t mode, const char* text) {
    const auto fd = open(path, O_CREAT | O_RDWR | O_TRUNC, mode);
    if (fd < 0) {
        return false;
    }
    const auto written = write_text(fd, text);
    close(fd);
    return written;
}

bool overlay_file_stat_matches(const char* path, uint32_t uid, uint32_t gid, uint32_t mode) {
    struct stat info{};
    if (stat(path, &info) != 0) {
        return false;
    }
    if (info.st_uid != uid) {
        return false;
    }
    if (info.st_gid != gid) {
        return false;
    }
    return (info.st_mode & 0777) == mode;
}

int32_t userns_overlay_worker_check() {
    const auto child = fork();
    if (child < 0) {
        return -1;
    }
    if (!child) {
        if (setgroups(0, nullptr) != 0) {
            _exit(1);
        }
        if (setresgid(2, 2, 2) != 0) {
            _exit(2);
        }
        if (setresuid(2, 2, 2) != 0) {
            _exit(3);
        }
        auto fd = open(MINIOS_LAB_FS_USERNS_OVL_MERGED_META, O_RDONLY);
        if (fd < 0) {
            _exit(4);
        }
        close(fd);
        fd = open(MINIOS_LAB_FS_USERNS_OVL_MERGED_META, O_WRONLY);
        if (fd >= 0) {
            close(fd);
            _exit(5);
        }
        if (errno != EACCES) {
            _exit(6);
        }
        fd = open(MINIOS_LAB_FS_USERNS_OVL_MERGED_ACL, O_RDONLY);
        if (fd < 0) {
            _exit(7);
        }
        close(fd);
        fd = open(MINIOS_LAB_FS_USERNS_OVL_MERGED_ACL, O_WRONLY);
        if (fd >= 0) {
            close(fd);
            _exit(8);
        }
        if (errno != EACCES) {
            _exit(9);
        }
        fd = open(MINIOS_LAB_FS_USERNS_OVL_MERGED_LOWER_ACL, O_RDONLY);
        if (fd < 0) {
            _exit(10);
        }
        close(fd);
        fd = open(MINIOS_LAB_FS_USERNS_OVL_MERGED_LOWER_ACL, O_WRONLY);
        if (fd >= 0) {
            close(fd);
            _exit(11);
        }
        _exit(errno == EACCES ? 0 : 12);
    }
    int32_t status = 0;
    if (waitpid(child, &status, 0) != child) {
        return -2;
    }
    if (!WIFEXITED(status)) {
        return -3;
    }
    return WEXITSTATUS(status);
}

bool overlay_make_multi_file(const char* dir, const char* name, const char* text) {
    if (mkdir(dir, 0755) != 0) {
        if (errno != EEXIST) {
            return false;
        }
    }
    char path[256]{};
    if (strlen(dir) + 1 + strlen(name) + 1 > sizeof(path)) {
        return false;
    }
    strcpy(path, dir);
    strcat(path, "/");
    strcat(path, name);
    return overlay_write_new_file(path, 0644, text);
}

int32_t userns_overlay_multi_checks() {
    if (mkdir(MINIOS_LAB_FS_USERNS_OVL_MULTI_LOWER2, 0755) != 0) {
        return 1;
    }
    if (mkdir(MINIOS_LAB_FS_USERNS_OVL_MULTI_LOWER3, 0755) != 0) {
        return 1;
    }
    if (!overlay_mount_tmpfs(MINIOS_LAB_FS_USERNS_OVL_MULTI_LOWER2)) {
        return 2;
    }
    if (!overlay_mount_tmpfs(MINIOS_LAB_FS_USERNS_OVL_MULTI_LOWER3)) {
        return 2;
    }
    if (mkdir(MINIOS_LAB_FS_USERNS_OVL_MULTI_UPPER_ROOT, 0755) != 0) {
        return 3;
    }
    if (mkdir(MINIOS_LAB_FS_USERNS_OVL_MULTI_WORK_ROOT, 0755) != 0) {
        return 3;
    }
    if (mkdir(MINIOS_LAB_FS_USERNS_OVL_MULTI_MERGED, 0755) != 0) {
        return 3;
    }
    {
        char upper_multi[256]{};
        strcpy(upper_multi, MINIOS_LAB_FS_USERNS_OVL_MULTI_UPPER_ROOT);
        strcat(upper_multi, "/multi");
        if (mkdir(upper_multi, 0755) != 0) {
            return 3;
        }
        char upper_opaque[256]{};
        strcpy(upper_opaque, upper_multi);
        strcat(upper_opaque, "/opaque");
        if (mkdir(upper_opaque, 0755) != 0) {
            return 3;
        }
        if (!overlay_make_multi_file(upper_opaque, "upper-only", MINIOS_LAB_FS_USERNS_OVL_MULTI_OPAQUE_UPPER_ONLY)) {
            return 3;
        }
        if (setxattr(upper_opaque, MINIOS_LAB_FS_USERNS_OVL_MULTI_OPAQUE_XATTR, "y", 1, 0) != 0) {
            return 3;
        }
    }
    // Create merged hierarchy and files explicitly with helper subdirectories.
    {
        char dir[256]{};
        strcpy(dir, MINIOS_LAB_FS_USERNS_OVL_MULTI_LOWER1);
        strcat(dir, "/multi");
        if (!overlay_make_multi_file(dir, "shared", MINIOS_LAB_FS_USERNS_OVL_MULTI_SHARED1)) {
            return 4;
        }
        if (!overlay_make_multi_file(dir, "only1", MINIOS_LAB_FS_USERNS_OVL_MULTI_ONLY1_TEXT)) {
            return 4;
        }
        strcat(dir, "/dir");
        if (!overlay_make_multi_file(dir, "a", "a-one")) {
            return 4;
        }
        if (!overlay_make_multi_file(dir, "b", MINIOS_LAB_FS_USERNS_OVL_MULTI_B_TEXT)) {
            return 4;
        }
        char opaque_lower[256]{};
        strcpy(opaque_lower, MINIOS_LAB_FS_USERNS_OVL_MULTI_LOWER1);
        strcat(opaque_lower, "/multi/opaque");
        if (!overlay_make_multi_file(opaque_lower, "lower-only", MINIOS_LAB_FS_USERNS_OVL_MULTI_OPAQUE_LOWER_ONLY)) {
            return 4;
        }
    }
    {
        char dir[256]{};
        strcpy(dir, MINIOS_LAB_FS_USERNS_OVL_MULTI_LOWER2);
        strcat(dir, "/multi");
        if (!overlay_make_multi_file(dir, "shared", MINIOS_LAB_FS_USERNS_OVL_MULTI_SHARED2)) {
            return 5;
        }
        if (!overlay_make_multi_file(dir, "only2", MINIOS_LAB_FS_USERNS_OVL_MULTI_ONLY2_TEXT)) {
            return 5;
        }
        strcat(dir, "/dir");
        if (!overlay_make_multi_file(dir, "b", "b-two")) {
            return 5;
        }
        if (!overlay_make_multi_file(dir, "c", MINIOS_LAB_FS_USERNS_OVL_MULTI_C2_TEXT)) {
            return 5;
        }
    }
    {
        char dir[256]{};
        strcpy(dir, MINIOS_LAB_FS_USERNS_OVL_MULTI_LOWER3);
        strcat(dir, "/multi");
        if (!overlay_make_multi_file(dir, "shared", MINIOS_LAB_FS_USERNS_OVL_MULTI_SHARED3)) {
            return 6;
        }
        if (!overlay_make_multi_file(dir, "only3", MINIOS_LAB_FS_USERNS_OVL_MULTI_ONLY3_TEXT)) {
            return 6;
        }
        strcat(dir, "/dir");
        if (!overlay_make_multi_file(dir, "c", MINIOS_LAB_FS_USERNS_OVL_MULTI_C3_TEXT)) {
            return 6;
        }
        if (!overlay_make_multi_file(dir, "d", MINIOS_LAB_FS_USERNS_OVL_MULTI_D_TEXT)) {
            return 6;
        }
    }
    char options[512]{};
    strcpy(options, "lowerdir=");
    strcat(options, MINIOS_LAB_FS_USERNS_OVL_MULTI_LOWER1);
    strcat(options, ":");
    strcat(options, MINIOS_LAB_FS_USERNS_OVL_MULTI_LOWER2);
    strcat(options, ":");
    strcat(options, MINIOS_LAB_FS_USERNS_OVL_MULTI_LOWER3);
    strcat(options, ",upperdir=");
    strcat(options, MINIOS_LAB_FS_USERNS_OVL_MULTI_UPPER_ROOT);
    strcat(options, ",workdir=");
    strcat(options, MINIOS_LAB_FS_USERNS_OVL_MULTI_WORK_ROOT);
    strcat(options, ",userxattr");
    if (syscall(SYS_mount, "overlay", MINIOS_LAB_FS_USERNS_OVL_MULTI_MERGED, "overlay", 0, options) != 0) {
        return 7;
    }
    {
        char opaque_dir[256]{};
        char opaque_upper[256]{};
        char opaque_lower[256]{};
        strcpy(opaque_dir, MINIOS_LAB_FS_USERNS_OVL_MULTI_MERGED);
        strcat(opaque_dir, "/multi/opaque");
        strcpy(opaque_upper, opaque_dir);
        strcat(opaque_upper, "/upper-only");
        strcpy(opaque_lower, opaque_dir);
        strcat(opaque_lower, "/lower-only");
        if (!mount_marker_matches(opaque_upper, MINIOS_LAB_FS_USERNS_OVL_MULTI_OPAQUE_UPPER_ONLY)) {
            return 11;
        }
        struct stat opaque_info{};
        if (stat(opaque_lower, &opaque_info) == 0) {
            return 11;
        }
        if (errno != ENOENT) {
            return 11;
        }
        if (!directory_has_entry(opaque_dir, "upper-only")) {
            return 11;
        }
        if (directory_has_entry(opaque_dir, "lower-only")) {
            return 11;
        }
    }
    if (!mount_marker_matches(MINIOS_LAB_FS_USERNS_OVL_MULTI_MERGED_SHARED, MINIOS_LAB_FS_USERNS_OVL_MULTI_SHARED1)) {
        return 8;
    }
    if (!mount_marker_matches(MINIOS_LAB_FS_USERNS_OVL_MULTI_MERGED_ONLY1, MINIOS_LAB_FS_USERNS_OVL_MULTI_ONLY1_TEXT)) {
        return 8;
    }
    if (!mount_marker_matches(MINIOS_LAB_FS_USERNS_OVL_MULTI_MERGED_ONLY2, MINIOS_LAB_FS_USERNS_OVL_MULTI_ONLY2_TEXT)) {
        return 8;
    }
    if (!mount_marker_matches(MINIOS_LAB_FS_USERNS_OVL_MULTI_MERGED_ONLY3, MINIOS_LAB_FS_USERNS_OVL_MULTI_ONLY3_TEXT)) {
        return 8;
    }
    if (!mount_marker_matches(MINIOS_LAB_FS_USERNS_OVL_MULTI_MERGED_DIR_B, MINIOS_LAB_FS_USERNS_OVL_MULTI_B_TEXT)) {
        return 9;
    }
    if (!mount_marker_matches(MINIOS_LAB_FS_USERNS_OVL_MULTI_MERGED_DIR_C, MINIOS_LAB_FS_USERNS_OVL_MULTI_C2_TEXT)) {
        return 9;
    }
    if (!mount_marker_matches(MINIOS_LAB_FS_USERNS_OVL_MULTI_MERGED_DIR_D, MINIOS_LAB_FS_USERNS_OVL_MULTI_D_TEXT)) {
        return 9;
    }
    if (!directory_has_entry(MINIOS_LAB_FS_USERNS_OVL_MULTI_MERGED_SUBDIR, "a")) {
        return 10;
    }
    if (!directory_has_entry(MINIOS_LAB_FS_USERNS_OVL_MULTI_MERGED_SUBDIR, "b")) {
        return 10;
    }
    if (!directory_has_entry(MINIOS_LAB_FS_USERNS_OVL_MULTI_MERGED_SUBDIR, "c")) {
        return 10;
    }
    if (!directory_has_entry(MINIOS_LAB_FS_USERNS_OVL_MULTI_MERGED_SUBDIR, "d")) {
        return 10;
    }
    if (!directory_has_entry(MINIOS_LAB_FS_USERNS_OVL_MULTI_MERGED_DIR, "shared")) {
        return 10;
    }
    if (!directory_has_entry(MINIOS_LAB_FS_USERNS_OVL_MULTI_MERGED_DIR, "only1")) {
        return 10;
    }
    if (!directory_has_entry(MINIOS_LAB_FS_USERNS_OVL_MULTI_MERGED_DIR, "only2")) {
        return 10;
    }
    if (!directory_has_entry(MINIOS_LAB_FS_USERNS_OVL_MULTI_MERGED_DIR, "only3")) {
        return 10;
    }
    if (!directory_has_entry(MINIOS_LAB_FS_USERNS_OVL_MULTI_MERGED_DIR, "dir")) {
        return 10;
    }

    auto fd = open(MINIOS_LAB_FS_USERNS_OVL_MULTI_MERGED_ONLY2, O_WRONLY | O_TRUNC);
    if (fd < 0) {
        return 11;
    }
    if (!write_text(fd, MINIOS_LAB_FS_USERNS_OVL_MULTI_COPY_TEXT)) {
        close(fd);
        return 12;
    }
    close(fd);
    if (!mount_marker_matches(MINIOS_LAB_FS_USERNS_OVL_MULTI_MERGED_ONLY2, MINIOS_LAB_FS_USERNS_OVL_MULTI_COPY_TEXT)) {
        return 13;
    }
    if (!mount_marker_matches(MINIOS_LAB_FS_USERNS_OVL_MULTI_UPPER_ONLY2, MINIOS_LAB_FS_USERNS_OVL_MULTI_COPY_TEXT)) {
        return 14;
    }
    char lower2_copy[64]{};
    strcpy(lower2_copy, MINIOS_LAB_FS_USERNS_OVL_MULTI_LOWER2);
    strcat(lower2_copy, "/multi/only2");
    if (!mount_marker_matches(lower2_copy, MINIOS_LAB_FS_USERNS_OVL_MULTI_ONLY2_TEXT)) {
        return 15;
    }
    if (!overlay_write_new_file(MINIOS_LAB_FS_USERNS_OVL_MULTI_MERGED_NEW, 0644,
                                MINIOS_LAB_FS_USERNS_OVL_MULTI_NEW_TEXT)) {
        return 16;
    }
    if (!mount_marker_matches(MINIOS_LAB_FS_USERNS_OVL_MULTI_UPPER_NEW, MINIOS_LAB_FS_USERNS_OVL_MULTI_NEW_TEXT)) {
        return 17;
    }
    if (unlink(MINIOS_LAB_FS_USERNS_OVL_MULTI_MERGED_SHARED) != 0) {
        return 18;
    }
    struct stat info{};
    if (stat(MINIOS_LAB_FS_USERNS_OVL_MULTI_MERGED_SHARED, &info) == 0) {
        return 19;
    }
    if (errno != ENOENT) {
        return 19;
    }
    char lower_shared[256]{};
    strcpy(lower_shared, MINIOS_LAB_FS_USERNS_OVL_MULTI_LOWER1);
    strcat(lower_shared, "/multi/shared");
    if (!mount_marker_matches(lower_shared, MINIOS_LAB_FS_USERNS_OVL_MULTI_SHARED1)) {
        return 20;
    }
    strcpy(lower_shared, MINIOS_LAB_FS_USERNS_OVL_MULTI_LOWER2);
    strcat(lower_shared, "/multi/shared");
    if (!mount_marker_matches(lower_shared, MINIOS_LAB_FS_USERNS_OVL_MULTI_SHARED2)) {
        return 21;
    }
    strcpy(lower_shared, MINIOS_LAB_FS_USERNS_OVL_MULTI_LOWER3);
    strcat(lower_shared, "/multi/shared");
    if (!mount_marker_matches(lower_shared, MINIOS_LAB_FS_USERNS_OVL_MULTI_SHARED3)) {
        return 22;
    }
    if (!overlay_write_new_file(MINIOS_LAB_FS_USERNS_OVL_MULTI_MERGED_SHARED, 0644,
                                MINIOS_LAB_FS_USERNS_OVL_MULTI_REBORN_TEXT)) {
        return 23;
    }
    if (!mount_marker_matches(MINIOS_LAB_FS_USERNS_OVL_MULTI_MERGED_SHARED,
                              MINIOS_LAB_FS_USERNS_OVL_MULTI_REBORN_TEXT)) {
        return 24;
    }
    if (unlink(MINIOS_LAB_FS_USERNS_OVL_MULTI_MERGED_DIR_C) != 0) {
        return 25;
    }
    if (stat(MINIOS_LAB_FS_USERNS_OVL_MULTI_MERGED_DIR_C, &info) == 0) {
        return 26;
    }
    if (errno != ENOENT) {
        return 26;
    }
    if (directory_has_entry(MINIOS_LAB_FS_USERNS_OVL_MULTI_MERGED_SUBDIR, "c")) {
        return 27;
    }
    if (!mount_marker_matches(MINIOS_LAB_FS_USERNS_OVL_MULTI_MERGED_DIR_B, MINIOS_LAB_FS_USERNS_OVL_MULTI_B_TEXT)) {
        return 28;
    }
    if (!mount_marker_matches(MINIOS_LAB_FS_USERNS_OVL_MULTI_MERGED_DIR_D, MINIOS_LAB_FS_USERNS_OVL_MULTI_D_TEXT)) {
        return 28;
    }
    if (syscall(SYS_umount2, MINIOS_LAB_FS_USERNS_OVL_MULTI_MERGED, 0) != 0) {
        return 29;
    }
    if (stat(MINIOS_LAB_FS_USERNS_OVL_MULTI_MERGED_SHARED, &info) == 0) {
        return 30;
    }
    if (errno != ENOENT) {
        return 30;
    }
    return 0;
}

bool overlay_mount_raw(const char* target, const char* options) {
    return syscall(SYS_mount, "overlay", target, "overlay", 0, options) == 0;
}

bool overlay_mount_options(const char* target, const char* lower, const char* upper, const char* work,
                           const char* extra) {
    char options[512]{};
    strcpy(options, "lowerdir=");
    strcat(options, lower);
    strcat(options, ",upperdir=");
    strcat(options, upper);
    strcat(options, ",workdir=");
    strcat(options, work);
    if (extra && extra[0]) {
        strcat(options, ",");
        strcat(options, extra);
    }
    return syscall(SYS_mount, "overlay", target, "overlay", 0, options) == 0;
}

bool overlay_directory_entries(const char* path, LabOverlayDirEntry* out, size_t capacity, size_t& count) {
    count = 0;
    const auto fd = open(path, O_RDONLY | O_DIRECTORY);
    if (fd < 0) {
        return false;
    }
    char buffer[2048]{};
    bool ok = true;
    for (;;) {
        const auto bytes = syscall(SYS_getdents64, fd, buffer, sizeof(buffer));
        if (bytes < 0) {
            ok = false;
            break;
        }
        if (bytes == 0) {
            break;
        }
        size_t offset = 0;
        while (offset + 19 <= static_cast<size_t>(bytes)) {
            const auto* const entry = buffer + offset;
            uint16_t records = 0;
            memcpy(&records, entry + 16, sizeof(records));
            if (records < 19 || offset + records > static_cast<size_t>(bytes)) {
                ok = false;
                break;
            }
            const auto* const name = entry + 19;
            const auto max_name = static_cast<size_t>(records - 19);
            size_t name_length = 0;
            while (name_length < max_name && name[name_length]) {
                ++name_length;
            }
            if (name_length >= sizeof(out[0].name) || count >= capacity) {
                ok = false;
                break;
            }
            bool dot_entry = name_length == 1 && name[0] == '.';
            if (name_length == 2 && name[0] == '.') {
                if (name[1] == '.') {
                    dot_entry = true;
                }
            }
            if (!dot_entry) {
                memcpy(out[count].name, name, name_length);
                out[count].name[name_length] = '\0';
                ++count;
            }
            offset += records;
        }
        if (!ok) {
            break;
        }
    }
    close(fd);
    return ok;
}

bool overlay_join_entry_path(char* out, size_t capacity, const char* directory, const char* name) {
    if (strlen(directory) + 1 + strlen(name) + 1 > capacity) {
        return false;
    }
    strcpy(out, directory);
    strcat(out, "/");
    strcat(out, name);
    return true;
}

bool overlay_hex_digit(char ch) {
    if (ch >= '0' && ch <= '9') {
        return true;
    }
    return ch >= 'a' && ch <= 'f';
}

bool overlay_index_name_valid(const char* name) {
    const auto length = strlen(name);
    if (length < MINIOS_LAB_FS_OVL_ADV_INDEX_NAME_MIN_BYTES) {
        return false;
    }
    if ((length % 2) != 0) {
        return false;
    }
    for (size_t i = 0; i < length; ++i) {
        if (!overlay_hex_digit(name[i])) {
            return false;
        }
    }
    return true;
}

bool overlay_path_is_directory(const char* path) {
    struct stat info{};
    if (stat(path, &info) != 0) {
        return false;
    }
    return S_ISDIR(info.st_mode);
}

bool overlay_xattr_nonempty(const char* path, const char* name) {
    return getxattr(path, name, nullptr, 0) > 0;
}

int32_t run_overlay_index_checks() {
    if (!overlay_write_new_file(MINIOS_LAB_FS_OVL_ADV_INDEX_LOWER_FILE, 0644, MINIOS_LAB_FS_OVL_ADV_INDEX_LOWER_TEXT)) {
        return 1;
    }
    if (mkdir(MINIOS_LAB_FS_OVL_ADV_INDEX_LOWER_DIR, 0755) != 0) {
        return 1;
    }
    const auto* const lower = MINIOS_LAB_FS_OVL_ADV_LOWER;
    if (mkdir(MINIOS_LAB_FS_OVL_ADV_INDEX_UPPER, 0755) != 0) {
        return 2;
    }
    if (mkdir(MINIOS_LAB_FS_OVL_ADV_INDEX_WORK, 0755) != 0) {
        return 2;
    }
    if (mkdir(MINIOS_LAB_FS_OVL_ADV_INDEX_MERGED, 0755) != 0) {
        return 2;
    }
    if (!overlay_mount_options(MINIOS_LAB_FS_OVL_ADV_INDEX_MERGED, lower, MINIOS_LAB_FS_OVL_ADV_INDEX_UPPER,
                               MINIOS_LAB_FS_OVL_ADV_INDEX_WORK, "index=on")) {
        return 3;
    }
    if (!overlay_path_is_directory(MINIOS_LAB_FS_OVL_ADV_INDEX_WORK_INDEX)) {
        (void)syscall(SYS_umount2, MINIOS_LAB_FS_OVL_ADV_INDEX_MERGED, 0);
        return 4;
    }
    if (chmod(MINIOS_LAB_FS_OVL_ADV_INDEX_MERGED_FILE, 0600) != 0 ||
        chmod(MINIOS_LAB_FS_OVL_ADV_INDEX_MERGED_DIR, 0700) != 0) {
        (void)syscall(SYS_umount2, MINIOS_LAB_FS_OVL_ADV_INDEX_MERGED, 0);
        return 5;
    }
    if (!overlay_xattr_nonempty(MINIOS_LAB_FS_OVL_ADV_INDEX_UPPER_FILE, MINIOS_LAB_FS_OVL_ADV_ORIGIN_XATTR) ||
        !overlay_xattr_nonempty(MINIOS_LAB_FS_OVL_ADV_INDEX_UPPER_DIR, MINIOS_LAB_FS_OVL_ADV_ORIGIN_XATTR)) {
        (void)syscall(SYS_umount2, MINIOS_LAB_FS_OVL_ADV_INDEX_MERGED, 0);
        return 6;
    }
    LabOverlayDirEntry entries[MINIOS_LAB_FS_OVL_ADV_INDEX_MAX_ENTRIES]{};
    size_t entry_count = 0;
    if (!overlay_directory_entries(MINIOS_LAB_FS_OVL_ADV_INDEX_WORK_INDEX, entries,
                                   MINIOS_LAB_FS_OVL_ADV_INDEX_MAX_ENTRIES, entry_count)) {
        (void)syscall(SYS_umount2, MINIOS_LAB_FS_OVL_ADV_INDEX_MERGED, 0);
        return 7;
    }
    if (entry_count != 0) {
        (void)syscall(SYS_umount2, MINIOS_LAB_FS_OVL_ADV_INDEX_MERGED, 0);
        return 7;
    }
    if (syscall(SYS_umount2, MINIOS_LAB_FS_OVL_ADV_INDEX_MERGED, 0) != 0) {
        return 8;
    }
    if (!overlay_write_new_file(MINIOS_LAB_FS_OVL_ADV_EXPORT_LOWER_FILE, 0644,
                                MINIOS_LAB_FS_OVL_ADV_EXPORT_LOWER_TEXT)) {
        return 9;
    }
    if (mkdir(MINIOS_LAB_FS_OVL_ADV_EXPORT_LOWER_DIR, 0755) != 0) {
        return 9;
    }
    if (mkdir(MINIOS_LAB_FS_OVL_ADV_EXPORT_UPPER, 0755) != 0) {
        return 10;
    }
    if (mkdir(MINIOS_LAB_FS_OVL_ADV_EXPORT_WORK, 0755) != 0) {
        return 10;
    }
    if (mkdir(MINIOS_LAB_FS_OVL_ADV_EXPORT_MERGED, 0755) != 0) {
        return 10;
    }
    if (!overlay_mount_options(MINIOS_LAB_FS_OVL_ADV_EXPORT_MERGED, lower, MINIOS_LAB_FS_OVL_ADV_EXPORT_UPPER,
                               MINIOS_LAB_FS_OVL_ADV_EXPORT_WORK, "nfs_export=on")) {
        return 11;
    }
    if (!overlay_path_is_directory(MINIOS_LAB_FS_OVL_ADV_EXPORT_WORK_INDEX)) {
        (void)syscall(SYS_umount2, MINIOS_LAB_FS_OVL_ADV_EXPORT_MERGED, 0);
        return 12;
    }
    if (chmod(MINIOS_LAB_FS_OVL_ADV_EXPORT_MERGED_FILE, 0600) != 0 ||
        chmod(MINIOS_LAB_FS_OVL_ADV_EXPORT_MERGED_DIR, 0700) != 0) {
        (void)syscall(SYS_umount2, MINIOS_LAB_FS_OVL_ADV_EXPORT_MERGED, 0);
        return 13;
    }
    if (!overlay_directory_entries(MINIOS_LAB_FS_OVL_ADV_EXPORT_WORK_INDEX, entries,
                                   MINIOS_LAB_FS_OVL_ADV_INDEX_MAX_ENTRIES, entry_count)) {
        (void)syscall(SYS_umount2, MINIOS_LAB_FS_OVL_ADV_EXPORT_MERGED, 0);
        return 14;
    }
    if (entry_count != 2) {
        (void)syscall(SYS_umount2, MINIOS_LAB_FS_OVL_ADV_EXPORT_MERGED, 0);
        return 14;
    }
    bool saw_regular = false;
    bool saw_directory = false;
    char regular_index_path[MINIOS_LAB_FS_OVL_ADV_INDEX_PATH_BYTES]{};
    for (size_t i = 0; i < entry_count; ++i) {
        if (!overlay_index_name_valid(entries[i].name)) {
            (void)syscall(SYS_umount2, MINIOS_LAB_FS_OVL_ADV_EXPORT_MERGED, 0);
            return 15;
        }
        char entry_path[MINIOS_LAB_FS_OVL_ADV_INDEX_PATH_BYTES]{};
        if (!overlay_join_entry_path(entry_path, sizeof(entry_path), MINIOS_LAB_FS_OVL_ADV_EXPORT_WORK_INDEX,
                                     entries[i].name)) {
            (void)syscall(SYS_umount2, MINIOS_LAB_FS_OVL_ADV_EXPORT_MERGED, 0);
            return 15;
        }
        struct stat entry_info{};
        if (stat(entry_path, &entry_info) != 0) {
            (void)syscall(SYS_umount2, MINIOS_LAB_FS_OVL_ADV_EXPORT_MERGED, 0);
            return 16;
        }
        if (S_ISREG(entry_info.st_mode)) {
            saw_regular = true;
            if (!overlay_xattr_nonempty(entry_path, MINIOS_LAB_FS_OVL_ADV_ORIGIN_XATTR) ||
                !mount_marker_matches(entry_path, MINIOS_LAB_FS_OVL_ADV_EXPORT_LOWER_TEXT)) {
                (void)syscall(SYS_umount2, MINIOS_LAB_FS_OVL_ADV_EXPORT_MERGED, 0);
                return 17;
            }
            struct stat upper_info{};
            if (stat(MINIOS_LAB_FS_OVL_ADV_EXPORT_UPPER_FILE, &upper_info) != 0) {
                (void)syscall(SYS_umount2, MINIOS_LAB_FS_OVL_ADV_EXPORT_MERGED, 0);
                return 18;
            }
            if (upper_info.st_ino != entry_info.st_ino) {
                (void)syscall(SYS_umount2, MINIOS_LAB_FS_OVL_ADV_EXPORT_MERGED, 0);
                return 18;
            }
            if (entry_info.st_nlink < 2) {
                (void)syscall(SYS_umount2, MINIOS_LAB_FS_OVL_ADV_EXPORT_MERGED, 0);
                return 18;
            }
            strcpy(regular_index_path, entry_path);
        } else if (S_ISDIR(entry_info.st_mode)) {
            saw_directory = true;
            if (!overlay_xattr_nonempty(entry_path, MINIOS_LAB_FS_OVL_ADV_UPPER_XATTR)) {
                (void)syscall(SYS_umount2, MINIOS_LAB_FS_OVL_ADV_EXPORT_MERGED, 0);
                return 19;
            }
        }
    }
    if (!saw_regular || !saw_directory) {
        (void)syscall(SYS_umount2, MINIOS_LAB_FS_OVL_ADV_EXPORT_MERGED, 0);
        return 20;
    }
    const auto export_fd = open(MINIOS_LAB_FS_OVL_ADV_EXPORT_MERGED_FILE, O_WRONLY | O_TRUNC);
    if (export_fd < 0 || !write_text(export_fd, MINIOS_LAB_FS_OVL_ADV_EXPORT_UPDATED_TEXT)) {
        if (export_fd >= 0) {
            close(export_fd);
        }
        (void)syscall(SYS_umount2, MINIOS_LAB_FS_OVL_ADV_EXPORT_MERGED, 0);
        return 21;
    }
    close(export_fd);
    if (!mount_marker_matches(MINIOS_LAB_FS_OVL_ADV_EXPORT_MERGED_FILE, MINIOS_LAB_FS_OVL_ADV_EXPORT_UPDATED_TEXT)) {
        (void)syscall(SYS_umount2, MINIOS_LAB_FS_OVL_ADV_EXPORT_MERGED, 0);
        return 22;
    }
    if (!mount_marker_matches(MINIOS_LAB_FS_OVL_ADV_EXPORT_UPPER_FILE, MINIOS_LAB_FS_OVL_ADV_EXPORT_UPDATED_TEXT)) {
        (void)syscall(SYS_umount2, MINIOS_LAB_FS_OVL_ADV_EXPORT_MERGED, 0);
        return 22;
    }
    if (!mount_marker_matches(regular_index_path, MINIOS_LAB_FS_OVL_ADV_EXPORT_UPDATED_TEXT)) {
        (void)syscall(SYS_umount2, MINIOS_LAB_FS_OVL_ADV_EXPORT_MERGED, 0);
        return 22;
    }
    if (syscall(SYS_umount2, MINIOS_LAB_FS_OVL_ADV_EXPORT_MERGED, 0) != 0) {
        return 23;
    }
    if (!overlay_write_new_file(MINIOS_LAB_FS_OVL_ADV_EXPORT_VERITY_LOWER_FILE, 0644,
                                MINIOS_LAB_FS_OVL_ADV_EXPORT_VERITY_LOWER_TEXT)) {
        return 24;
    }
    if (mkdir(MINIOS_LAB_FS_OVL_ADV_EXPORT_VERITY_UPPER, 0755) != 0) {
        return 24;
    }
    if (mkdir(MINIOS_LAB_FS_OVL_ADV_EXPORT_VERITY_WORK, 0755) != 0) {
        return 24;
    }
    if (mkdir(MINIOS_LAB_FS_OVL_ADV_EXPORT_VERITY_MERGED, 0755) != 0) {
        return 24;
    }
    if (!overlay_mount_options(MINIOS_LAB_FS_OVL_ADV_EXPORT_VERITY_MERGED, lower,
                               MINIOS_LAB_FS_OVL_ADV_EXPORT_VERITY_UPPER, MINIOS_LAB_FS_OVL_ADV_EXPORT_VERITY_WORK,
                               "nfs_export=on,verity=on")) {
        return 25;
    }
    if (!overlay_path_is_directory(MINIOS_LAB_FS_OVL_ADV_EXPORT_VERITY_WORK_INDEX)) {
        (void)syscall(SYS_umount2, MINIOS_LAB_FS_OVL_ADV_EXPORT_VERITY_MERGED, 0);
        return 26;
    }
    if (chmod(MINIOS_LAB_FS_OVL_ADV_EXPORT_VERITY_MERGED_FILE, 0600) != 0 ||
        !mount_marker_matches(MINIOS_LAB_FS_OVL_ADV_EXPORT_VERITY_MERGED_FILE,
                              MINIOS_LAB_FS_OVL_ADV_EXPORT_VERITY_LOWER_TEXT)) {
        (void)syscall(SYS_umount2, MINIOS_LAB_FS_OVL_ADV_EXPORT_VERITY_MERGED, 0);
        return 27;
    }
    if (getxattr(MINIOS_LAB_FS_OVL_ADV_EXPORT_VERITY_UPPER_FILE, MINIOS_LAB_FS_OVL_ADV_META_XATTR, nullptr, 0) != 0 ||
        !overlay_xattr_nonempty(MINIOS_LAB_FS_OVL_ADV_EXPORT_VERITY_UPPER_FILE, MINIOS_LAB_FS_OVL_ADV_ORIGIN_XATTR)) {
        (void)syscall(SYS_umount2, MINIOS_LAB_FS_OVL_ADV_EXPORT_VERITY_MERGED, 0);
        return 28;
    }
    if (!overlay_directory_entries(MINIOS_LAB_FS_OVL_ADV_EXPORT_VERITY_WORK_INDEX, entries,
                                   MINIOS_LAB_FS_OVL_ADV_INDEX_MAX_ENTRIES, entry_count)) {
        (void)syscall(SYS_umount2, MINIOS_LAB_FS_OVL_ADV_EXPORT_VERITY_MERGED, 0);
        return 29;
    }
    if (entry_count != 0) {
        (void)syscall(SYS_umount2, MINIOS_LAB_FS_OVL_ADV_EXPORT_VERITY_MERGED, 0);
        return 29;
    }
    if (syscall(SYS_umount2, MINIOS_LAB_FS_OVL_ADV_EXPORT_VERITY_MERGED, 0) != 0) {
        return 30;
    }
    if (running_minios()) {
        constexpr char MINIOS_LAB_FS_OVL_ADV_BAD_OPTIONS[][64] = {"index=bad", "nfs_export=bad",
                                                                  "nfs_export=on,index=off",
                                                                  "nfs_export=on,metacopy=on",
                                                                  "nfs_export=on,metacopy=on,index=on"};
        for (const auto* const bad : MINIOS_LAB_FS_OVL_ADV_BAD_OPTIONS) {
            errno = 0;
            if (overlay_mount_options(MINIOS_LAB_FS_OVL_ADV_INDEX_MERGED, lower, MINIOS_LAB_FS_OVL_ADV_INDEX_UPPER,
                                      MINIOS_LAB_FS_OVL_ADV_INDEX_WORK, bad) ||
                errno != EINVAL) {
                return 31;
            }
        }
    }
    return 0;
}

bool overlay_make_dirs(const char* a, const char* b, const char* c) {
    if (mkdir(a, 0755) != 0) {
        return false;
    }
    if (mkdir(b, 0755) != 0) {
        return false;
    }
    return mkdir(c, 0755) == 0;
}

bool overlay_xattr_size_matches(const char* path, const char* name, ssize_t expected) {
    return getxattr(path, name, nullptr, 0) == expected;
}

int32_t run_overlay_uuid_checks(const char* lower) {
    if (!overlay_write_new_file(MINIOS_LAB_FS_OVL_ADV_OPT_UUID_LOWER_FILE, 0644,
                                MINIOS_LAB_FS_OVL_ADV_OPT_UUID_LOWER_TEXT)) {
        return 1;
    }
    if (!overlay_make_dirs(MINIOS_LAB_FS_OVL_ADV_OPT_UUID_UPPER, MINIOS_LAB_FS_OVL_ADV_OPT_UUID_WORK,
                           MINIOS_LAB_FS_OVL_ADV_OPT_UUID_MERGED)) {
        return 2;
    }
    if (!overlay_mount_options(MINIOS_LAB_FS_OVL_ADV_OPT_UUID_MERGED, lower, MINIOS_LAB_FS_OVL_ADV_OPT_UUID_UPPER,
                               MINIOS_LAB_FS_OVL_ADV_OPT_UUID_WORK, "uuid=on,index=on")) {
        return 3;
    }
    if (!overlay_xattr_size_matches(MINIOS_LAB_FS_OVL_ADV_OPT_UUID_UPPER, MINIOS_LAB_FS_OVL_ADV_UUID_XATTR, 16)) {
        return 4;
    }
    uint8_t first_uuid[16]{};
    if (getxattr(MINIOS_LAB_FS_OVL_ADV_OPT_UUID_UPPER, MINIOS_LAB_FS_OVL_ADV_UUID_XATTR, first_uuid,
                 sizeof(first_uuid)) != static_cast<ssize_t>(sizeof(first_uuid))) {
        return 4;
    }
    if (chmod(MINIOS_LAB_FS_OVL_ADV_OPT_UUID_MERGED_FILE, 0600) != 0 ||
        !overlay_xattr_nonempty(MINIOS_LAB_FS_OVL_ADV_OPT_UUID_UPPER_FILE, MINIOS_LAB_FS_OVL_ADV_ORIGIN_XATTR)) {
        return 5;
    }
    if (syscall(SYS_umount2, MINIOS_LAB_FS_OVL_ADV_OPT_UUID_MERGED, 0) != 0) {
        return 6;
    }
    if (!overlay_mount_options(MINIOS_LAB_FS_OVL_ADV_OPT_UUID_MERGED, lower, MINIOS_LAB_FS_OVL_ADV_OPT_UUID_UPPER,
                               MINIOS_LAB_FS_OVL_ADV_OPT_UUID_WORK, "uuid=on,index=on")) {
        return 7;
    }
    uint8_t second_uuid[16]{};
    if (getxattr(MINIOS_LAB_FS_OVL_ADV_OPT_UUID_UPPER, MINIOS_LAB_FS_OVL_ADV_UUID_XATTR, second_uuid,
                 sizeof(second_uuid)) != static_cast<ssize_t>(sizeof(second_uuid)) ||
        memcmp(first_uuid, second_uuid, sizeof(first_uuid)) != 0) {
        return 8;
    }
    if (syscall(SYS_umount2, MINIOS_LAB_FS_OVL_ADV_OPT_UUID_MERGED, 0) != 0) {
        return 9;
    }
    if (!overlay_make_dirs(MINIOS_LAB_FS_OVL_ADV_OPT_UUID_OFF_UPPER, MINIOS_LAB_FS_OVL_ADV_OPT_UUID_OFF_WORK,
                           MINIOS_LAB_FS_OVL_ADV_OPT_UUID_OFF_MERGED)) {
        return 10;
    }
    if (!overlay_mount_options(MINIOS_LAB_FS_OVL_ADV_OPT_UUID_OFF_MERGED, lower,
                               MINIOS_LAB_FS_OVL_ADV_OPT_UUID_OFF_UPPER, MINIOS_LAB_FS_OVL_ADV_OPT_UUID_OFF_WORK,
                               "uuid=off")) {
        return 11;
    }
    errno = 0;
    if (getxattr(MINIOS_LAB_FS_OVL_ADV_OPT_UUID_OFF_UPPER, MINIOS_LAB_FS_OVL_ADV_UUID_XATTR, nullptr, 0) != -1 ||
        errno != ENODATA) {
        return 12;
    }
    if (syscall(SYS_umount2, MINIOS_LAB_FS_OVL_ADV_OPT_UUID_OFF_MERGED, 0) != 0) {
        return 13;
    }
    if (!overlay_make_dirs(MINIOS_LAB_FS_OVL_ADV_OPT_UUID_NULL_UPPER, MINIOS_LAB_FS_OVL_ADV_OPT_UUID_NULL_WORK,
                           MINIOS_LAB_FS_OVL_ADV_OPT_UUID_NULL_MERGED)) {
        return 14;
    }
    if (!overlay_mount_options(MINIOS_LAB_FS_OVL_ADV_OPT_UUID_NULL_MERGED, lower,
                               MINIOS_LAB_FS_OVL_ADV_OPT_UUID_NULL_UPPER, MINIOS_LAB_FS_OVL_ADV_OPT_UUID_NULL_WORK,
                               "uuid=null")) {
        return 15;
    }
    errno = 0;
    if (getxattr(MINIOS_LAB_FS_OVL_ADV_OPT_UUID_NULL_UPPER, MINIOS_LAB_FS_OVL_ADV_UUID_XATTR, nullptr, 0) != -1 ||
        errno != ENODATA) {
        return 16;
    }
    if (syscall(SYS_umount2, MINIOS_LAB_FS_OVL_ADV_OPT_UUID_NULL_MERGED, 0) != 0) {
        return 17;
    }
    if (!overlay_make_dirs(MINIOS_LAB_FS_OVL_ADV_OPT_UUID_AUTO_UPPER, MINIOS_LAB_FS_OVL_ADV_OPT_UUID_AUTO_WORK,
                           MINIOS_LAB_FS_OVL_ADV_OPT_UUID_AUTO_MERGED)) {
        return 18;
    }
    if (!overlay_mount_options(MINIOS_LAB_FS_OVL_ADV_OPT_UUID_AUTO_MERGED, lower,
                               MINIOS_LAB_FS_OVL_ADV_OPT_UUID_AUTO_UPPER, MINIOS_LAB_FS_OVL_ADV_OPT_UUID_AUTO_WORK,
                               "uuid=auto")) {
        return 19;
    }
    if (!overlay_xattr_size_matches(MINIOS_LAB_FS_OVL_ADV_OPT_UUID_AUTO_UPPER, MINIOS_LAB_FS_OVL_ADV_UUID_XATTR, 16)) {
        return 20;
    }
    if (syscall(SYS_umount2, MINIOS_LAB_FS_OVL_ADV_OPT_UUID_AUTO_MERGED, 0) != 0) {
        return 21;
    }
    return 0;
}

int32_t run_overlay_xino_checks(const char* lower) {
    if (mkdir(MINIOS_LAB_FS_OVL_ADV_OPT_XINO_LOWER2, 0755) != 0) {
        return 1;
    }
    if (!overlay_mount_tmpfs(MINIOS_LAB_FS_OVL_ADV_OPT_XINO_LOWER2)) {
        return 2;
    }
    const auto xino_one_dir_made = mkdir(MINIOS_LAB_FS_OVL_ADV_OPT_XINO_ONE_DIR, 0755);
    if (xino_one_dir_made != 0) {
        return 3;
    }
    const auto xino_two_dir_made = mkdir(MINIOS_LAB_FS_OVL_ADV_OPT_XINO_TWO_DIR, 0755);
    if (xino_two_dir_made != 0) {
        return 3;
    }
    if (!overlay_write_new_file(MINIOS_LAB_FS_OVL_ADV_OPT_XINO_ONE_FILE, 0644,
                                MINIOS_LAB_FS_OVL_ADV_OPT_XINO_ONE_TEXT) ||
        !overlay_write_new_file(MINIOS_LAB_FS_OVL_ADV_OPT_XINO_TWO_FILE, 0644,
                                MINIOS_LAB_FS_OVL_ADV_OPT_XINO_TWO_TEXT)) {
        return 3;
    }
    char multi_lower[512]{};
    strcpy(multi_lower, lower);
    strcat(multi_lower, ":");
    strcat(multi_lower, MINIOS_LAB_FS_OVL_ADV_OPT_XINO_LOWER2);
    struct stat lower_one{};
    struct stat lower_two{};
    struct stat lower_one_dir{};
    struct stat lower_two_dir{};
    if (stat(MINIOS_LAB_FS_OVL_ADV_OPT_XINO_ONE_FILE, &lower_one) != 0) {
        return 4;
    }
    if (stat(MINIOS_LAB_FS_OVL_ADV_OPT_XINO_TWO_FILE, &lower_two) != 0) {
        return 4;
    }
    if (stat(MINIOS_LAB_FS_OVL_ADV_OPT_XINO_ONE_DIR, &lower_one_dir) != 0) {
        return 4;
    }
    if (stat(MINIOS_LAB_FS_OVL_ADV_OPT_XINO_TWO_DIR, &lower_two_dir) != 0) {
        return 4;
    }
    if (!overlay_make_dirs(MINIOS_LAB_FS_OVL_ADV_OPT_XINO_OFF_UPPER, MINIOS_LAB_FS_OVL_ADV_OPT_XINO_OFF_WORK,
                           MINIOS_LAB_FS_OVL_ADV_OPT_XINO_OFF_MERGED)) {
        return 5;
    }
    if (!overlay_mount_options(MINIOS_LAB_FS_OVL_ADV_OPT_XINO_OFF_MERGED, multi_lower,
                               MINIOS_LAB_FS_OVL_ADV_OPT_XINO_OFF_UPPER, MINIOS_LAB_FS_OVL_ADV_OPT_XINO_OFF_WORK,
                               "xino=off")) {
        return 6;
    }
    struct stat merged_one{};
    struct stat merged_two{};
    struct stat merged_one_dir{};
    struct stat merged_two_dir{};
    if (stat(MINIOS_LAB_FS_OVL_ADV_OPT_XINO_ONE_OFF_MERGED, &merged_one) != 0) {
        return 7;
    }
    if (stat(MINIOS_LAB_FS_OVL_ADV_OPT_XINO_TWO_OFF_MERGED, &merged_two) != 0) {
        return 7;
    }
    if (stat(MINIOS_LAB_FS_OVL_ADV_OPT_XINO_ONE_DIR_OFF_MERGED, &merged_one_dir) != 0) {
        return 7;
    }
    if (stat(MINIOS_LAB_FS_OVL_ADV_OPT_XINO_TWO_DIR_OFF_MERGED, &merged_two_dir) != 0) {
        return 7;
    }
    if (merged_one.st_ino != lower_one.st_ino || merged_two.st_ino != lower_two.st_ino) {
        return 8;
    }
    if (merged_one_dir.st_ino == lower_one_dir.st_ino || merged_two_dir.st_ino == lower_two_dir.st_ino) {
        return 8;
    }
    if (merged_one_dir.st_ino == merged_two_dir.st_ino) {
        return 8;
    }
    if (syscall(SYS_umount2, MINIOS_LAB_FS_OVL_ADV_OPT_XINO_OFF_MERGED, 0) != 0) {
        return 9;
    }
    if (!overlay_make_dirs(MINIOS_LAB_FS_OVL_ADV_OPT_XINO_ON_UPPER, MINIOS_LAB_FS_OVL_ADV_OPT_XINO_ON_WORK,
                           MINIOS_LAB_FS_OVL_ADV_OPT_XINO_ON_MERGED)) {
        return 10;
    }
    if (!overlay_mount_options(MINIOS_LAB_FS_OVL_ADV_OPT_XINO_ON_MERGED, multi_lower,
                               MINIOS_LAB_FS_OVL_ADV_OPT_XINO_ON_UPPER, MINIOS_LAB_FS_OVL_ADV_OPT_XINO_ON_WORK,
                               "xino=on")) {
        return 11;
    }
    if (stat(MINIOS_LAB_FS_OVL_ADV_OPT_XINO_ONE_MERGED, &merged_one) != 0) {
        return 12;
    }
    if (stat(MINIOS_LAB_FS_OVL_ADV_OPT_XINO_TWO_MERGED, &merged_two) != 0) {
        return 12;
    }
    if (stat(MINIOS_LAB_FS_OVL_ADV_OPT_XINO_ONE_DIR_ON_MERGED, &merged_one_dir) != 0) {
        return 12;
    }
    if (stat(MINIOS_LAB_FS_OVL_ADV_OPT_XINO_TWO_DIR_ON_MERGED, &merged_two_dir) != 0) {
        return 12;
    }
    if ((merged_one.st_ino >> MINIOS_LAB_FS_OVL_ADV_OPT_XINO_HIGH_SHIFT) != 1 ||
        (merged_two.st_ino >> MINIOS_LAB_FS_OVL_ADV_OPT_XINO_HIGH_SHIFT) != 2) {
        return 13;
    }
    if ((merged_one_dir.st_ino >> MINIOS_LAB_FS_OVL_ADV_OPT_XINO_HIGH_SHIFT) != 1 ||
        (merged_two_dir.st_ino >> MINIOS_LAB_FS_OVL_ADV_OPT_XINO_HIGH_SHIFT) != 2) {
        return 13;
    }
    if ((merged_one.st_ino & MINIOS_LAB_FS_OVL_ADV_OPT_XINO_LOW_MASK) != lower_one.st_ino ||
        (merged_two.st_ino & MINIOS_LAB_FS_OVL_ADV_OPT_XINO_LOW_MASK) != lower_two.st_ino) {
        return 14;
    }
    if ((merged_one_dir.st_ino & MINIOS_LAB_FS_OVL_ADV_OPT_XINO_LOW_MASK) != lower_one_dir.st_ino ||
        (merged_two_dir.st_ino & MINIOS_LAB_FS_OVL_ADV_OPT_XINO_LOW_MASK) != lower_two_dir.st_ino) {
        return 14;
    }
    if (syscall(SYS_umount2, MINIOS_LAB_FS_OVL_ADV_OPT_XINO_ON_MERGED, 0) != 0) {
        return 15;
    }
    if (!overlay_make_dirs(MINIOS_LAB_FS_OVL_ADV_OPT_XINO_AUTO_UPPER, MINIOS_LAB_FS_OVL_ADV_OPT_XINO_AUTO_WORK,
                           MINIOS_LAB_FS_OVL_ADV_OPT_XINO_AUTO_MERGED)) {
        return 16;
    }
    if (!overlay_mount_options(MINIOS_LAB_FS_OVL_ADV_OPT_XINO_AUTO_MERGED, multi_lower,
                               MINIOS_LAB_FS_OVL_ADV_OPT_XINO_AUTO_UPPER, MINIOS_LAB_FS_OVL_ADV_OPT_XINO_AUTO_WORK,
                               "xino=auto")) {
        return 17;
    }
    if (stat(MINIOS_LAB_FS_OVL_ADV_OPT_XINO_ONE_AUTO_MERGED, &merged_one) != 0) {
        return 18;
    }
    if (stat(MINIOS_LAB_FS_OVL_ADV_OPT_XINO_TWO_AUTO_MERGED, &merged_two) != 0) {
        return 18;
    }
    if (stat(MINIOS_LAB_FS_OVL_ADV_OPT_XINO_ONE_DIR_AUTO_MERGED, &merged_one_dir) != 0) {
        return 18;
    }
    if (stat(MINIOS_LAB_FS_OVL_ADV_OPT_XINO_TWO_DIR_AUTO_MERGED, &merged_two_dir) != 0) {
        return 18;
    }
    if ((merged_one.st_ino >> MINIOS_LAB_FS_OVL_ADV_OPT_XINO_HIGH_SHIFT) != 1 ||
        (merged_two.st_ino >> MINIOS_LAB_FS_OVL_ADV_OPT_XINO_HIGH_SHIFT) != 2) {
        return 19;
    }
    if ((merged_one_dir.st_ino >> MINIOS_LAB_FS_OVL_ADV_OPT_XINO_HIGH_SHIFT) != 1 ||
        (merged_two_dir.st_ino >> MINIOS_LAB_FS_OVL_ADV_OPT_XINO_HIGH_SHIFT) != 2) {
        return 19;
    }
    if (syscall(SYS_umount2, MINIOS_LAB_FS_OVL_ADV_OPT_XINO_AUTO_MERGED, 0) != 0) {
        return 20;
    }
    if (syscall(SYS_umount2, MINIOS_LAB_FS_OVL_ADV_OPT_XINO_LOWER2, 0) != 0) {
        return 21;
    }
    return 0;
}

int32_t run_overlay_work_cleanup_checks(const char* lower) {
    if (!overlay_make_dirs(MINIOS_LAB_FS_OVL_ADV_OPT_WORK_CLEAN_UPPER, MINIOS_LAB_FS_OVL_ADV_OPT_WORK_CLEAN_WORK,
                           MINIOS_LAB_FS_OVL_ADV_OPT_WORK_CLEAN_MERGED)) {
        return 1;
    }
    if (!overlay_mount_options(MINIOS_LAB_FS_OVL_ADV_OPT_WORK_CLEAN_MERGED, lower,
                               MINIOS_LAB_FS_OVL_ADV_OPT_WORK_CLEAN_UPPER, MINIOS_LAB_FS_OVL_ADV_OPT_WORK_CLEAN_WORK,
                               "")) {
        return 2;
    }
    if (!overlay_path_is_directory(MINIOS_LAB_FS_OVL_ADV_OPT_WORK_CLEAN_TREE)) {
        return 3;
    }
    if (syscall(SYS_umount2, MINIOS_LAB_FS_OVL_ADV_OPT_WORK_CLEAN_MERGED, 0) != 0) {
        return 4;
    }
    const auto stale_dir_made = mkdir(MINIOS_LAB_FS_OVL_ADV_OPT_WORK_CLEAN_DIR, 0755);
    if (stale_dir_made != 0) {
        return 5;
    }
    if (!overlay_write_new_file(MINIOS_LAB_FS_OVL_ADV_OPT_WORK_CLEAN_STALE, 0644, "stale")) {
        return 5;
    }
    if (!overlay_write_new_file(MINIOS_LAB_FS_OVL_ADV_OPT_WORK_CLEAN_NESTED, 0644, "nested")) {
        return 5;
    }
    if (!overlay_mount_options(MINIOS_LAB_FS_OVL_ADV_OPT_WORK_CLEAN_MERGED, lower,
                               MINIOS_LAB_FS_OVL_ADV_OPT_WORK_CLEAN_UPPER, MINIOS_LAB_FS_OVL_ADV_OPT_WORK_CLEAN_WORK,
                               "")) {
        return 6;
    }
    struct stat stale_info{};
    errno = 0;
    const auto stale_present = stat(MINIOS_LAB_FS_OVL_ADV_OPT_WORK_CLEAN_STALE, &stale_info);
    if (stale_present == 0) {
        return 7;
    }
    if (errno != ENOENT) {
        return 7;
    }
    errno = 0;
    const auto nested_present = stat(MINIOS_LAB_FS_OVL_ADV_OPT_WORK_CLEAN_NESTED, &stale_info);
    if (nested_present == 0) {
        return 8;
    }
    if (errno != ENOENT) {
        return 8;
    }
    errno = 0;
    const auto dir_present = stat(MINIOS_LAB_FS_OVL_ADV_OPT_WORK_CLEAN_DIR, &stale_info);
    if (dir_present == 0) {
        return 9;
    }
    if (errno != ENOENT) {
        return 9;
    }
    if (syscall(SYS_umount2, MINIOS_LAB_FS_OVL_ADV_OPT_WORK_CLEAN_MERGED, 0) != 0) {
        return 10;
    }
    if (!running_minios()) {
        return 0;
    }
    const auto incompat_made = mkdir(MINIOS_LAB_FS_OVL_ADV_OPT_WORK_CLEAN_INCOMPAT, 0755);
    if (incompat_made != 0) {
        return 11;
    }
    const auto incompat_volatile_made = mkdir(MINIOS_LAB_FS_OVL_ADV_OPT_WORK_CLEAN_INCOMPAT_VOLATILE, 0755);
    if (incompat_volatile_made != 0) {
        return 11;
    }
    errno = 0;
    const auto incompat_mounted = overlay_mount_options(MINIOS_LAB_FS_OVL_ADV_OPT_WORK_CLEAN_MERGED, lower,
                                                        MINIOS_LAB_FS_OVL_ADV_OPT_WORK_CLEAN_UPPER,
                                                        MINIOS_LAB_FS_OVL_ADV_OPT_WORK_CLEAN_WORK, "");
    if (incompat_mounted) {
        return 12;
    }
    if (errno != EINVAL) {
        return 12;
    }
    return 0;
}

int32_t run_overlay_volatile_checks(const char* lower) {
    if (!overlay_write_new_file(MINIOS_LAB_FS_OVL_ADV_OPT_VOLATILE_LOWER_FILE, 0644,
                                MINIOS_LAB_FS_OVL_ADV_OPT_VOLATILE_LOWER_TEXT)) {
        return 1;
    }
    if (!overlay_make_dirs(MINIOS_LAB_FS_OVL_ADV_OPT_VOLATILE_UPPER, MINIOS_LAB_FS_OVL_ADV_OPT_VOLATILE_WORK,
                           MINIOS_LAB_FS_OVL_ADV_OPT_VOLATILE_MERGED)) {
        return 2;
    }
    if (!overlay_mount_options(MINIOS_LAB_FS_OVL_ADV_OPT_VOLATILE_MERGED, lower,
                               MINIOS_LAB_FS_OVL_ADV_OPT_VOLATILE_UPPER, MINIOS_LAB_FS_OVL_ADV_OPT_VOLATILE_WORK,
                               "volatile")) {
        return 3;
    }
    if (!overlay_path_is_directory(MINIOS_LAB_FS_OVL_ADV_OPT_VOLATILE_DIR) ||
        !directory_has_entry(MINIOS_LAB_FS_OVL_ADV_OPT_VOLATILE_DIR, "dirty")) {
        return 4;
    }
    struct stat marker_info{};
    if (stat(MINIOS_LAB_FS_OVL_ADV_OPT_VOLATILE_MARKER, &marker_info) != 0) {
        return 5;
    }
    const auto fd = open(MINIOS_LAB_FS_OVL_ADV_OPT_VOLATILE_MERGED_FILE, O_WRONLY | O_TRUNC);
    if (fd < 0 || !write_text(fd, MINIOS_LAB_FS_OVL_ADV_OPT_VOLATILE_UPDATED_TEXT)) {
        if (fd >= 0) {
            close(fd);
        }
        return 6;
    }
    if (fsync(fd) != 0) {
        close(fd);
        return 7;
    }
    close(fd);
    if (!mount_marker_matches(MINIOS_LAB_FS_OVL_ADV_OPT_VOLATILE_MERGED_FILE,
                              MINIOS_LAB_FS_OVL_ADV_OPT_VOLATILE_UPDATED_TEXT) ||
        !mount_marker_matches(MINIOS_LAB_FS_OVL_ADV_OPT_VOLATILE_UPPER_FILE,
                              MINIOS_LAB_FS_OVL_ADV_OPT_VOLATILE_UPDATED_TEXT)) {
        return 8;
    }
    if (syscall(SYS_umount2, MINIOS_LAB_FS_OVL_ADV_OPT_VOLATILE_MERGED, 0) != 0) {
        return 9;
    }
    if (running_minios()) {
        errno = 0;
        if (overlay_mount_options(MINIOS_LAB_FS_OVL_ADV_OPT_VOLATILE_MERGED, lower,
                                  MINIOS_LAB_FS_OVL_ADV_OPT_VOLATILE_UPPER, MINIOS_LAB_FS_OVL_ADV_OPT_VOLATILE_WORK,
                                  "volatile") ||
            errno != EINVAL) {
            return 10;
        }
    }
    return 0;
}

int32_t run_overlay_option_checks() {
    const auto* const lower = MINIOS_LAB_FS_OVL_ADV_LOWER;
    const auto uuid_result = run_overlay_uuid_checks(lower);
    if (uuid_result) {
        return uuid_result;
    }
    const auto xino_result = run_overlay_xino_checks(lower);
    if (xino_result) {
        return 30 + xino_result;
    }
    const auto work_cleanup_result = run_overlay_work_cleanup_checks(lower);
    if (work_cleanup_result) {
        return 120 + work_cleanup_result;
    }
    const auto volatile_result = run_overlay_volatile_checks(lower);
    if (volatile_result) {
        return 60 + volatile_result;
    }
    if (running_minios()) {
        constexpr char MINIOS_LAB_FS_OVL_ADV_OPT_BAD[][24] = {"uuid=bad", "xino=bad", "volatile=on"};
        for (const auto* const bad : MINIOS_LAB_FS_OVL_ADV_OPT_BAD) {
            errno = 0;
            if (overlay_mount_options(MINIOS_LAB_FS_OVL_ADV_OPT_VOLATILE_MERGED, lower,
                                      MINIOS_LAB_FS_OVL_ADV_OPT_VOLATILE_UPPER, MINIOS_LAB_FS_OVL_ADV_OPT_VOLATILE_WORK,
                                      bad) ||
                errno != EINVAL) {
                return 90;
            }
        }
    }
    return 0;
}

int32_t run_overlay_layer_option_checks() {
    if (mkdir(MINIOS_LAB_FS_OVL_ADV_PLUS_ONE_DIR, 0755) != 0) {
        return 1;
    }
    if (mkdir(MINIOS_LAB_FS_OVL_ADV_PLUS_TWO_DIR, 0755) != 0) {
        return 1;
    }
    if (mkdir(MINIOS_LAB_FS_OVL_ADV_PLUS_DATA_DIR, 0755) != 0) {
        return 1;
    }
    if (!overlay_write_new_file(MINIOS_LAB_FS_OVL_ADV_PLUS_ONE_FILE, 0644, MINIOS_LAB_FS_OVL_ADV_PLUS_ONE_TEXT)) {
        return 2;
    }
    if (!overlay_write_new_file(MINIOS_LAB_FS_OVL_ADV_PLUS_ONE_DUP, 0644, MINIOS_LAB_FS_OVL_ADV_PLUS_TOP_TEXT)) {
        return 2;
    }
    if (!overlay_write_new_file(MINIOS_LAB_FS_OVL_ADV_PLUS_TWO_FILE, 0644, MINIOS_LAB_FS_OVL_ADV_PLUS_TWO_TEXT)) {
        return 2;
    }
    if (!overlay_write_new_file(MINIOS_LAB_FS_OVL_ADV_PLUS_TWO_DUP, 0644, MINIOS_LAB_FS_OVL_ADV_PLUS_SECOND_TEXT)) {
        return 2;
    }
    if (!overlay_write_new_file(MINIOS_LAB_FS_OVL_ADV_PLUS_DATA_FILE, 0644, MINIOS_LAB_FS_OVL_ADV_PLUS_DATA_TEXT)) {
        return 2;
    }
    if (!overlay_write_new_file(MINIOS_LAB_FS_OVL_ADV_PLUS_META, 0644, "")) {
        return 2;
    }
    if (setxattr(MINIOS_LAB_FS_OVL_ADV_PLUS_META, MINIOS_LAB_FS_OVL_ADV_META_XATTR, "", 0, 0) != 0 ||
        setxattr(MINIOS_LAB_FS_OVL_ADV_PLUS_META, MINIOS_LAB_FS_OVL_ADV_REDIR_XATTR,
                 MINIOS_LAB_FS_OVL_ADV_DATA_REDIRECT_VALUE, strlen(MINIOS_LAB_FS_OVL_ADV_DATA_REDIRECT_VALUE),
                 0) != 0) {
        return 2;
    }
    if (!overlay_make_dirs(MINIOS_LAB_FS_OVL_ADV_PLUS_UPPER, MINIOS_LAB_FS_OVL_ADV_PLUS_WORK,
                           MINIOS_LAB_FS_OVL_ADV_PLUS_MERGED)) {
        return 3;
    }
    char options[1024]{};
    strcpy(options, "lowerdir+=");
    strcat(options, MINIOS_LAB_FS_OVL_ADV_PLUS_ONE_DIR);
    strcat(options, ",lowerdir+=");
    strcat(options, MINIOS_LAB_FS_OVL_ADV_PLUS_TWO_DIR);
    strcat(options, ",datadir+=");
    strcat(options, MINIOS_LAB_FS_OVL_ADV_PLUS_DATA_DIR);
    strcat(options, ",upperdir=");
    strcat(options, MINIOS_LAB_FS_OVL_ADV_PLUS_UPPER);
    strcat(options, ",workdir=");
    strcat(options, MINIOS_LAB_FS_OVL_ADV_PLUS_WORK);
    strcat(options, ",metacopy=on,redirect_dir=on,default_permissions");
    if (!overlay_mount_raw(MINIOS_LAB_FS_OVL_ADV_PLUS_MERGED, options)) {
        return 4;
    }
    if (!mount_marker_matches(MINIOS_LAB_FS_OVL_ADV_PLUS_MERGED_ONE, MINIOS_LAB_FS_OVL_ADV_PLUS_ONE_TEXT)) {
        (void)syscall(SYS_umount2, MINIOS_LAB_FS_OVL_ADV_PLUS_MERGED, 0);
        return 5;
    }
    if (!mount_marker_matches(MINIOS_LAB_FS_OVL_ADV_PLUS_MERGED_TWO, MINIOS_LAB_FS_OVL_ADV_PLUS_TWO_TEXT)) {
        (void)syscall(SYS_umount2, MINIOS_LAB_FS_OVL_ADV_PLUS_MERGED, 0);
        return 5;
    }
    if (!mount_marker_matches(MINIOS_LAB_FS_OVL_ADV_PLUS_MERGED_DUP, MINIOS_LAB_FS_OVL_ADV_PLUS_TOP_TEXT)) {
        (void)syscall(SYS_umount2, MINIOS_LAB_FS_OVL_ADV_PLUS_MERGED, 0);
        return 5;
    }
    if (!mount_marker_matches(MINIOS_LAB_FS_OVL_ADV_PLUS_MERGED_META, MINIOS_LAB_FS_OVL_ADV_PLUS_DATA_TEXT)) {
        (void)syscall(SYS_umount2, MINIOS_LAB_FS_OVL_ADV_PLUS_MERGED, 0);
        return 5;
    }
    struct stat payload_info{};
    if (stat(MINIOS_LAB_FS_OVL_ADV_PLUS_MERGED_PAYLOAD, &payload_info) == 0) {
        (void)syscall(SYS_umount2, MINIOS_LAB_FS_OVL_ADV_PLUS_MERGED, 0);
        return 6;
    }
    if (errno != ENOENT) {
        (void)syscall(SYS_umount2, MINIOS_LAB_FS_OVL_ADV_PLUS_MERGED, 0);
        return 6;
    }
    if (syscall(SYS_umount2, MINIOS_LAB_FS_OVL_ADV_PLUS_MERGED, 0) != 0) {
        return 7;
    }
    if (running_minios()) {
        constexpr char MINIOS_LAB_FS_OVL_ADV_PLUS_BAD_COUNT = 7;
        char bad_options[MINIOS_LAB_FS_OVL_ADV_PLUS_BAD_COUNT][1024]{};
        auto reset = [&](size_t index) { bad_options[index][0] = '\0'; };
        reset(0);
        strcpy(bad_options[0], "lowerdir=");
        strcat(bad_options[0], MINIOS_LAB_FS_OVL_ADV_PLUS_ONE_DIR);
        strcat(bad_options[0], ",lowerdir+=");
        strcat(bad_options[0], MINIOS_LAB_FS_OVL_ADV_PLUS_TWO_DIR);
        strcat(bad_options[0], ",upperdir=");
        strcat(bad_options[0], MINIOS_LAB_FS_OVL_ADV_PLUS_UPPER);
        strcat(bad_options[0], ",workdir=");
        strcat(bad_options[0], MINIOS_LAB_FS_OVL_ADV_PLUS_WORK);
        reset(1);
        strcpy(bad_options[1], "lowerdir+=");
        strcat(bad_options[1], MINIOS_LAB_FS_OVL_ADV_PLUS_ONE_DIR);
        strcat(bad_options[1], ",datadir+=");
        strcat(bad_options[1], MINIOS_LAB_FS_OVL_ADV_PLUS_DATA_DIR);
        strcat(bad_options[1], ",lowerdir+=");
        strcat(bad_options[1], MINIOS_LAB_FS_OVL_ADV_PLUS_TWO_DIR);
        strcat(bad_options[1], ",upperdir=");
        strcat(bad_options[1], MINIOS_LAB_FS_OVL_ADV_PLUS_UPPER);
        strcat(bad_options[1], ",workdir=");
        strcat(bad_options[1], MINIOS_LAB_FS_OVL_ADV_PLUS_WORK);
        strcat(bad_options[1], ",metacopy=on,redirect_dir=on");
        reset(2);
        strcpy(bad_options[2], "lowerdir+=");
        strcat(bad_options[2], MINIOS_LAB_FS_OVL_ADV_PLUS_ONE_DIR);
        strcat(bad_options[2], ",datadir+=");
        strcat(bad_options[2], MINIOS_LAB_FS_OVL_ADV_PLUS_DATA_DIR);
        strcat(bad_options[2], ",upperdir=");
        strcat(bad_options[2], MINIOS_LAB_FS_OVL_ADV_PLUS_UPPER);
        strcat(bad_options[2], ",workdir=");
        strcat(bad_options[2], MINIOS_LAB_FS_OVL_ADV_PLUS_WORK);
        strcat(bad_options[2], ",metacopy=off");
        reset(3);
        strcpy(bad_options[3], "datadir+=");
        strcat(bad_options[3], MINIOS_LAB_FS_OVL_ADV_PLUS_DATA_DIR);
        strcat(bad_options[3], ",lowerdir+=");
        strcat(bad_options[3], MINIOS_LAB_FS_OVL_ADV_PLUS_ONE_DIR);
        strcat(bad_options[3], ",upperdir=");
        strcat(bad_options[3], MINIOS_LAB_FS_OVL_ADV_PLUS_UPPER);
        strcat(bad_options[3], ",workdir=");
        strcat(bad_options[3], MINIOS_LAB_FS_OVL_ADV_PLUS_WORK);
        strcat(bad_options[3], ",metacopy=on,redirect_dir=on");
        reset(4);
        strcpy(bad_options[4], "lowerdir+=");
        strcat(bad_options[4], MINIOS_LAB_FS_OVL_ADV_PLUS_ONE_DIR);
        strcat(bad_options[4], ",datadir+=");
        strcat(bad_options[4], MINIOS_LAB_FS_OVL_ADV_PLUS_DATA_DIR);
        strcat(bad_options[4], ",upperdir=");
        strcat(bad_options[4], MINIOS_LAB_FS_OVL_ADV_PLUS_UPPER);
        strcat(bad_options[4], ",workdir=");
        strcat(bad_options[4], MINIOS_LAB_FS_OVL_ADV_PLUS_WORK);
        reset(5);
        strcpy(bad_options[5], "lowerdir+=");
        strcat(bad_options[5], MINIOS_LAB_FS_OVL_ADV_PLUS_ONE_DIR);
        strcat(bad_options[5], ",lowerdir+=");
        strcat(bad_options[5], MINIOS_LAB_FS_OVL_ADV_PLUS_TWO_DIR);
        strcat(bad_options[5], ",upperdir=");
        strcat(bad_options[5], MINIOS_LAB_FS_OVL_ADV_PLUS_UPPER);
        strcat(bad_options[5], ",workdir=");
        strcat(bad_options[5], MINIOS_LAB_FS_OVL_ADV_PLUS_WORK);
        strcat(bad_options[5], ",default_permissions=on");
        reset(6);
        strcpy(bad_options[6], "lowerdir+=");
        strcat(bad_options[6], MINIOS_LAB_FS_OVL_ADV_PLUS_ONE_DIR);
        strcat(bad_options[6], ",datadir+=");
        strcat(bad_options[6], MINIOS_LAB_FS_OVL_ADV_PLUS_DATA_DIR);
        strcat(bad_options[6], ",upperdir=");
        strcat(bad_options[6], MINIOS_LAB_FS_OVL_ADV_PLUS_UPPER);
        strcat(bad_options[6], ",workdir=");
        strcat(bad_options[6], MINIOS_LAB_FS_OVL_ADV_PLUS_WORK);
        strcat(bad_options[6], ",metacopy=on,redirect_dir=nofollow");
        for (size_t i = 0; i < MINIOS_LAB_FS_OVL_ADV_PLUS_BAD_COUNT; ++i) {
            errno = 0;
            if (overlay_mount_raw(MINIOS_LAB_FS_OVL_ADV_PLUS_MERGED, bad_options[i]) || errno != EINVAL) {
                return 20;
            }
        }
    }
    return 0;
}

bool overlay_write_pattern_file(const char* path, uint32_t length, uint32_t multiplier, uint32_t addend) {
    const auto fd = open(path, O_CREAT | O_RDWR | O_TRUNC, 0644);
    if (fd < 0) {
        return false;
    }
    uint8_t buffer[512]{};
    uint32_t offset = 0;
    bool ok = true;
    while (offset < length) {
        const auto remaining = length - offset;
        const auto chunk = remaining < sizeof(buffer) ? remaining : static_cast<uint32_t>(sizeof(buffer));
        for (uint32_t i = 0; i < chunk; ++i) {
            buffer[i] = static_cast<uint8_t>((offset + i) * multiplier + addend);
        }
        if (write(fd, buffer, chunk) != static_cast<ssize_t>(chunk)) {
            ok = false;
            break;
        }
        offset += chunk;
    }
    close(fd);
    return ok;
}

bool overlay_pattern_matches_file(const char* path, uint32_t length, uint32_t multiplier, uint32_t addend) {
    const auto fd = open(path, O_RDONLY);
    if (fd < 0) {
        return false;
    }
    uint8_t buffer[512]{};
    uint32_t offset = 0;
    bool ok = true;
    while (offset < length) {
        const auto remaining = length - offset;
        const auto chunk = remaining < sizeof(buffer) ? remaining : static_cast<uint32_t>(sizeof(buffer));
        if (read(fd, buffer, chunk) != static_cast<ssize_t>(chunk)) {
            ok = false;
            break;
        }
        for (uint32_t i = 0; i < chunk; ++i) {
            if (buffer[i] != static_cast<uint8_t>((offset + i) * multiplier + addend)) {
                ok = false;
                break;
            }
        }
        if (!ok) {
            break;
        }
        offset += chunk;
    }
    close(fd);
    return ok;
}

bool overlay_enable_verity(int fd, uint32_t algorithm, uint32_t block_size, const uint8_t* salt, uint32_t salt_size) {
    LabFsverityEnableArg arg{};
    arg.version = 1;
    arg.hash_algorithm = algorithm;
    arg.block_size = block_size;
    arg.salt_size = salt_size;
    arg.salt_ptr = reinterpret_cast<uint64_t>(salt);
    return syscall(SYS_ioctl, fd, MINIOS_LAB_FS_OVL_ADV_FSVERITY_IOCTL_ENABLE, &arg) == 0;
}

bool overlay_enable_verity_signed(int fd, uint32_t algorithm, uint32_t block_size, const uint8_t* salt,
                                  uint32_t salt_size, const uint8_t* signature, uint32_t signature_size,
                                  uintptr_t signature_ptr_override = 0) {
    LabFsverityEnableArg arg{};
    arg.version = 1;
    arg.hash_algorithm = algorithm;
    arg.block_size = block_size;
    arg.salt_size = salt_size;
    arg.salt_ptr = reinterpret_cast<uint64_t>(salt);
    arg.sig_size = signature_size;
    arg.sig_ptr =
        signature_ptr_override ? static_cast<uint64_t>(signature_ptr_override) : reinterpret_cast<uint64_t>(signature);
    return syscall(SYS_ioctl, fd, MINIOS_LAB_FS_OVL_ADV_FSVERITY_IOCTL_ENABLE, &arg) == 0;
}

bool overlay_measure_verity(int fd, LabFsverityDigest& digest) {
    digest = {};
    digest.size = sizeof(digest.digest);
    return syscall(SYS_ioctl, fd, MINIOS_LAB_FS_OVL_ADV_FSVERITY_IOCTL_MEASURE, &digest) == 0;
}

long overlay_read_verity_metadata(int fd, uint64_t type, uint64_t offset, uint64_t length, uint64_t buffer_ptr) {
    LabFsverityReadMetadataArg arg{};
    arg.metadata_type = type;
    arg.offset = offset;
    arg.length = length;
    arg.buf_ptr = buffer_ptr;
    errno = 0;
    return syscall(SYS_ioctl, fd, MINIOS_LAB_FS_OVL_ADV_FSVERITY_IOCTL_READ_METADATA, &arg);
}

int32_t run_overlay_fsverity_checks() {
    if (!running_minios()) {
        return 0;
    }
    if (!overlay_write_pattern_file(
            MINIOS_LAB_FS_OVL_ADV_FSVERITY_SHA256_FILE, MINIOS_LAB_FS_OVL_ADV_FSVERITY_SHA256_LENGTH,
            MINIOS_LAB_FS_OVL_ADV_FSVERITY_SHA256_MUL, MINIOS_LAB_FS_OVL_ADV_FSVERITY_SHA256_ADD)) {
        return 1;
    }
    if (!overlay_write_pattern_file(
            MINIOS_LAB_FS_OVL_ADV_FSVERITY_SHA512_FILE, MINIOS_LAB_FS_OVL_ADV_FSVERITY_SHA512_LENGTH,
            MINIOS_LAB_FS_OVL_ADV_FSVERITY_SHA512_MUL, MINIOS_LAB_FS_OVL_ADV_FSVERITY_SHA512_ADD)) {
        return 1;
    }
    const auto sha256_fd = open(MINIOS_LAB_FS_OVL_ADV_FSVERITY_SHA256_FILE, O_RDONLY);
    if (sha256_fd < 0) {
        return 2;
    }
    LabFsverityDigest measured{};
    errno = 0;
    if (overlay_measure_verity(sha256_fd, measured)) {
        close(sha256_fd);
        return 3;
    }
    if (errno != ENODATA) {
        close(sha256_fd);
        return 3;
    }
    uint8_t descriptor[MINIOS_LAB_FS_OVL_ADV_FSVERITY_DESCRIPTOR_BYTES]{};
    if (overlay_read_verity_metadata(sha256_fd, MINIOS_LAB_FS_OVL_ADV_FSVERITY_METADATA_DESCRIPTOR, 0,
                                     sizeof(descriptor), reinterpret_cast<uint64_t>(descriptor)) != -1) {
        close(sha256_fd);
        return 3;
    }
    if (errno != ENODATA) {
        close(sha256_fd);
        return 3;
    }
    uint64_t verity_flags = 1;
    if (syscall(SYS_ioctl, sha256_fd, MINIOS_LAB_FS_OVL_ADV_FSVERITY_IOCTL_GETFLAGS, &verity_flags) != 0) {
        close(sha256_fd);
        return 3;
    }
    if (verity_flags != 0) {
        close(sha256_fd);
        return 3;
    }
    LabStatx verity_statx{};
    if (syscall(SYS_statx, AT_FDCWD, MINIOS_LAB_FS_OVL_ADV_FSVERITY_SHA256_FILE, 0,
                MINIOS_LAB_FS_OVL_ADV_STATX_BASIC_MASK, &verity_statx) != 0) {
        close(sha256_fd);
        return 3;
    }
    if ((verity_statx.attributes & MINIOS_LAB_FS_OVL_ADV_STATX_ATTR_VERITY) != 0) {
        close(sha256_fd);
        return 3;
    }
    uint8_t salt[MINIOS_LAB_FS_OVL_ADV_FSVERITY_SALT_BYTES]{};
    for (size_t i = 0; i < sizeof(salt); ++i) {
        salt[i] = static_cast<uint8_t>(i);
    }
    if (!overlay_enable_verity(sha256_fd, MINIOS_LAB_FS_OVL_ADV_FSVERITY_SHA256_ALG,
                               MINIOS_LAB_FS_OVL_ADV_FSVERITY_BLOCK_BYTES, salt, sizeof(salt))) {
        close(sha256_fd);
        return 4;
    }
    if (!overlay_measure_verity(sha256_fd, measured)) {
        close(sha256_fd);
        return 5;
    }
    if (measured.algorithm != MINIOS_LAB_FS_OVL_ADV_FSVERITY_SHA256_ALG) {
        close(sha256_fd);
        return 5;
    }
    if (measured.size != MINIOS_LAB_FS_OVL_ADV_FSVERITY_SHA256_BYTES) {
        close(sha256_fd);
        return 5;
    }
    if (memcmp(measured.digest, MINIOS_LAB_FS_OVL_ADV_FSVERITY_SHA256_DIGEST,
               MINIOS_LAB_FS_OVL_ADV_FSVERITY_SHA256_BYTES) != 0) {
        close(sha256_fd);
        return 5;
    }
    verity_flags = 0;
    if (syscall(SYS_ioctl, sha256_fd, MINIOS_LAB_FS_OVL_ADV_FSVERITY_IOCTL_GETFLAGS, &verity_flags) != 0) {
        close(sha256_fd);
        return 5;
    }
    if (verity_flags != MINIOS_LAB_FS_OVL_ADV_FSVERITY_FLAG) {
        close(sha256_fd);
        return 5;
    }
    verity_statx = {};
    if (syscall(SYS_statx, AT_FDCWD, MINIOS_LAB_FS_OVL_ADV_FSVERITY_SHA256_FILE, 0,
                MINIOS_LAB_FS_OVL_ADV_STATX_BASIC_MASK, &verity_statx) != 0) {
        close(sha256_fd);
        return 5;
    }
    if ((verity_statx.attributes & MINIOS_LAB_FS_OVL_ADV_STATX_ATTR_VERITY) == 0) {
        close(sha256_fd);
        return 5;
    }
    if ((verity_statx.attributes_mask & MINIOS_LAB_FS_OVL_ADV_STATX_ATTR_VERITY) == 0) {
        close(sha256_fd);
        return 5;
    }
    if (overlay_read_verity_metadata(sha256_fd, MINIOS_LAB_FS_OVL_ADV_FSVERITY_METADATA_DESCRIPTOR, 0,
                                     sizeof(descriptor),
                                     reinterpret_cast<uint64_t>(descriptor)) != static_cast<long>(sizeof(descriptor))) {
        close(sha256_fd);
        return 30;
    }
    if (descriptor[0] != 1 || descriptor[1] != MINIOS_LAB_FS_OVL_ADV_FSVERITY_SHA256_ALG) {
        close(sha256_fd);
        return 30;
    }
    if (descriptor[2] != 12 || descriptor[3] != MINIOS_LAB_FS_OVL_ADV_FSVERITY_SALT_BYTES) {
        close(sha256_fd);
        return 30;
    }
    uint64_t descriptor_data_size = 0;
    for (size_t i = 0; i < sizeof(descriptor_data_size); ++i) {
        descriptor_data_size |= static_cast<uint64_t>(descriptor[8 + i]) << (i * 8);
    }
    if (descriptor_data_size != MINIOS_LAB_FS_OVL_ADV_FSVERITY_DATA_SIZE_SHA256) {
        close(sha256_fd);
        return 30;
    }
    if (memcmp(descriptor + MINIOS_LAB_FS_OVL_ADV_FSVERITY_DESCRIPTOR_ROOT_OFFSET,
               MINIOS_LAB_FS_OVL_ADV_FSVERITY_SHA256_ROOT, MINIOS_LAB_FS_OVL_ADV_FSVERITY_SHA256_BYTES) != 0) {
        close(sha256_fd);
        return 30;
    }
    if (memcmp(descriptor + MINIOS_LAB_FS_OVL_ADV_FSVERITY_DESCRIPTOR_SALT_OFFSET, salt, sizeof(salt)) != 0) {
        close(sha256_fd);
        return 30;
    }
    if (descriptor[sizeof(descriptor) - 1] != 0) {
        close(sha256_fd);
        return 30;
    }
    uint8_t root_slice[MINIOS_LAB_FS_OVL_ADV_FSVERITY_SHA256_BYTES]{};
    if (overlay_read_verity_metadata(sha256_fd, MINIOS_LAB_FS_OVL_ADV_FSVERITY_METADATA_DESCRIPTOR,
                                     MINIOS_LAB_FS_OVL_ADV_FSVERITY_DESCRIPTOR_ROOT_OFFSET, sizeof(root_slice),
                                     reinterpret_cast<uint64_t>(root_slice)) != static_cast<long>(sizeof(root_slice))) {
        close(sha256_fd);
        return 30;
    }
    if (memcmp(root_slice, MINIOS_LAB_FS_OVL_ADV_FSVERITY_SHA256_ROOT, sizeof(root_slice)) != 0) {
        close(sha256_fd);
        return 30;
    }
    if (overlay_read_verity_metadata(sha256_fd, MINIOS_LAB_FS_OVL_ADV_FSVERITY_METADATA_DESCRIPTOR,
                                     MINIOS_LAB_FS_OVL_ADV_FSVERITY_DESCRIPTOR_BYTES, sizeof(root_slice),
                                     reinterpret_cast<uint64_t>(root_slice)) != 0) {
        close(sha256_fd);
        return 30;
    }
    if (overlay_read_verity_metadata(sha256_fd, MINIOS_LAB_FS_OVL_ADV_FSVERITY_METADATA_DESCRIPTOR, 0, 512,
                                     reinterpret_cast<uint64_t>(descriptor)) != static_cast<long>(sizeof(descriptor))) {
        close(sha256_fd);
        return 30;
    }
    if (overlay_read_verity_metadata(sha256_fd, MINIOS_LAB_FS_OVL_ADV_FSVERITY_METADATA_DESCRIPTOR, 0, 8, 1) != -1) {
        close(sha256_fd);
        return 30;
    }
    if (errno != EFAULT) {
        close(sha256_fd);
        return 30;
    }
    if (overlay_read_verity_metadata(sha256_fd, MINIOS_LAB_FS_OVL_ADV_FSVERITY_METADATA_SIGNATURE, 0, 8,
                                     reinterpret_cast<uint64_t>(root_slice)) != -1) {
        close(sha256_fd);
        return 30;
    }
    if (errno != ENODATA) {
        close(sha256_fd);
        return 30;
    }
    if (overlay_read_verity_metadata(sha256_fd, MINIOS_LAB_FS_OVL_ADV_FSVERITY_METADATA_UNKNOWN, 0, 8,
                                     reinterpret_cast<uint64_t>(root_slice)) != -1) {
        close(sha256_fd);
        return 30;
    }
    if (errno != EINVAL) {
        close(sha256_fd);
        return 30;
    }
    if (overlay_read_verity_metadata(sha256_fd, MINIOS_LAB_FS_OVL_ADV_FSVERITY_METADATA_DESCRIPTOR, ~0ULL, 2,
                                     reinterpret_cast<uint64_t>(root_slice)) != -1) {
        close(sha256_fd);
        return 30;
    }
    if (errno != EINVAL) {
        close(sha256_fd);
        return 30;
    }
    LabFsverityReadMetadataArg reserved_arg{};
    reserved_arg.metadata_type = MINIOS_LAB_FS_OVL_ADV_FSVERITY_METADATA_DESCRIPTOR;
    reserved_arg.length = 8;
    reserved_arg.buf_ptr = reinterpret_cast<uint64_t>(root_slice);
    reserved_arg.reserved = 1;
    errno = 0;
    if (syscall(SYS_ioctl, sha256_fd, MINIOS_LAB_FS_OVL_ADV_FSVERITY_IOCTL_READ_METADATA, &reserved_arg) != -1) {
        close(sha256_fd);
        return 30;
    }
    if (errno != EINVAL) {
        close(sha256_fd);
        return 30;
    }
    uint8_t merkle[MINIOS_LAB_FS_OVL_ADV_FSVERITY_TREE_BYTES]{};
    if (overlay_read_verity_metadata(sha256_fd, MINIOS_LAB_FS_OVL_ADV_FSVERITY_METADATA_MERKLE_TREE, 0, sizeof(merkle),
                                     reinterpret_cast<uint64_t>(merkle)) != static_cast<long>(sizeof(merkle))) {
        close(sha256_fd);
        return 31;
    }
    if (memcmp(merkle, MINIOS_LAB_FS_OVL_ADV_FSVERITY_SHA256_BLOCK_HASH, MINIOS_LAB_FS_OVL_ADV_FSVERITY_SHA256_BYTES) !=
        0) {
        close(sha256_fd);
        return 31;
    }
    if (memcmp(merkle + MINIOS_LAB_FS_OVL_ADV_FSVERITY_SHA256_BYTES, MINIOS_LAB_FS_OVL_ADV_FSVERITY_SHA256_BLOCK_HASH,
               MINIOS_LAB_FS_OVL_ADV_FSVERITY_SHA256_BYTES) != 0) {
        close(sha256_fd);
        return 31;
    }
    if (memcmp(merkle + MINIOS_LAB_FS_OVL_ADV_FSVERITY_SHA256_BYTES * 2,
               MINIOS_LAB_FS_OVL_ADV_FSVERITY_SHA256_LAST_HASH, MINIOS_LAB_FS_OVL_ADV_FSVERITY_SHA256_BYTES) != 0) {
        close(sha256_fd);
        return 31;
    }
    if (merkle[MINIOS_LAB_FS_OVL_ADV_FSVERITY_SHA256_BYTES * 3] != 0 || merkle[sizeof(merkle) - 1] != 0) {
        close(sha256_fd);
        return 31;
    }
    if (overlay_read_verity_metadata(sha256_fd, MINIOS_LAB_FS_OVL_ADV_FSVERITY_METADATA_MERKLE_TREE,
                                     MINIOS_LAB_FS_OVL_ADV_FSVERITY_SHA256_BYTES,
                                     MINIOS_LAB_FS_OVL_ADV_FSVERITY_SHA256_BYTES,
                                     reinterpret_cast<uint64_t>(root_slice)) != static_cast<long>(sizeof(root_slice))) {
        close(sha256_fd);
        return 31;
    }
    if (memcmp(root_slice, MINIOS_LAB_FS_OVL_ADV_FSVERITY_SHA256_BLOCK_HASH, sizeof(root_slice)) != 0) {
        close(sha256_fd);
        return 31;
    }
    if (overlay_read_verity_metadata(sha256_fd, MINIOS_LAB_FS_OVL_ADV_FSVERITY_METADATA_MERKLE_TREE,
                                     MINIOS_LAB_FS_OVL_ADV_FSVERITY_TREE_BYTES, 8,
                                     reinterpret_cast<uint64_t>(root_slice)) != 0) {
        close(sha256_fd);
        return 31;
    }
    if (overlay_read_verity_metadata(sha256_fd, MINIOS_LAB_FS_OVL_ADV_FSVERITY_METADATA_MERKLE_TREE, 0, 8192,
                                     reinterpret_cast<uint64_t>(merkle)) != static_cast<long>(sizeof(merkle))) {
        close(sha256_fd);
        return 31;
    }
    errno = 0;
    if (overlay_enable_verity(sha256_fd, MINIOS_LAB_FS_OVL_ADV_FSVERITY_SHA256_ALG,
                              MINIOS_LAB_FS_OVL_ADV_FSVERITY_BLOCK_BYTES, salt, sizeof(salt))) {
        close(sha256_fd);
        return 6;
    }
    if (errno != EEXIST) {
        close(sha256_fd);
        return 6;
    }
    LabFsverityDigest small_digest{};
    small_digest.size = MINIOS_LAB_FS_OVL_ADV_FSVERITY_METACOPY_HEADER_BYTES + 8;
    errno = 0;
    if (syscall(SYS_ioctl, sha256_fd, MINIOS_LAB_FS_OVL_ADV_FSVERITY_IOCTL_MEASURE, &small_digest) == 0) {
        close(sha256_fd);
        return 7;
    }
    if (errno != EOVERFLOW) {
        close(sha256_fd);
        return 7;
    }
    close(sha256_fd);
    const auto sha512_fd = open(MINIOS_LAB_FS_OVL_ADV_FSVERITY_SHA512_FILE, O_RDONLY);
    if (sha512_fd < 0) {
        return 8;
    }
    LabFsverityEnableArg invalid_arg{};
    invalid_arg.version = 2;
    invalid_arg.hash_algorithm = MINIOS_LAB_FS_OVL_ADV_FSVERITY_SHA512_ALG;
    invalid_arg.block_size = MINIOS_LAB_FS_OVL_ADV_FSVERITY_BLOCK_BYTES;
    errno = 0;
    if (syscall(SYS_ioctl, sha512_fd, MINIOS_LAB_FS_OVL_ADV_FSVERITY_IOCTL_ENABLE, &invalid_arg) == 0) {
        close(sha512_fd);
        return 9;
    }
    if (errno != EINVAL) {
        close(sha512_fd);
        return 9;
    }
    errno = 0;
    if (overlay_enable_verity_signed(
            sha512_fd, MINIOS_LAB_FS_OVL_ADV_FSVERITY_SHA512_ALG, MINIOS_LAB_FS_OVL_ADV_FSVERITY_BLOCK_BYTES, nullptr,
            0, MINIOS_LAB_FS_OVL_ADV_FSVERITY_SIGNATURE, MINIOS_LAB_FS_OVL_ADV_FSVERITY_SIGNATURE_TOO_LONG)) {
        close(sha512_fd);
        return 10;
    }
    if (errno != EMSGSIZE) {
        close(sha512_fd);
        return 10;
    }
    errno = 0;
    if (overlay_enable_verity_signed(
            sha512_fd, MINIOS_LAB_FS_OVL_ADV_FSVERITY_SHA512_ALG, MINIOS_LAB_FS_OVL_ADV_FSVERITY_BLOCK_BYTES, nullptr,
            0, MINIOS_LAB_FS_OVL_ADV_FSVERITY_SIGNATURE, MINIOS_LAB_FS_OVL_ADV_FSVERITY_SIGNATURE_SIZE, 1)) {
        close(sha512_fd);
        return 10;
    }
    if (errno != EFAULT) {
        close(sha512_fd);
        return 10;
    }
    errno = 0;
    if (overlay_enable_verity_signed(sha512_fd, MINIOS_LAB_FS_OVL_ADV_FSVERITY_SHA512_ALG,
                                     MINIOS_LAB_FS_OVL_ADV_FSVERITY_BLOCK_BYTES, nullptr, 0, nullptr,
                                     MINIOS_LAB_FS_OVL_ADV_FSVERITY_SIGNATURE_SIZE)) {
        close(sha512_fd);
        return 10;
    }
    if (errno != EFAULT) {
        close(sha512_fd);
        return 10;
    }
    if (!overlay_enable_verity_signed(
            sha512_fd, MINIOS_LAB_FS_OVL_ADV_FSVERITY_SHA512_ALG, MINIOS_LAB_FS_OVL_ADV_FSVERITY_BLOCK_BYTES, nullptr,
            0, MINIOS_LAB_FS_OVL_ADV_FSVERITY_SIGNATURE, MINIOS_LAB_FS_OVL_ADV_FSVERITY_SIGNATURE_SIZE)) {
        close(sha512_fd);
        return 10;
    }
    if (!overlay_measure_verity(sha512_fd, measured)) {
        close(sha512_fd);
        return 11;
    }
    if (measured.algorithm != MINIOS_LAB_FS_OVL_ADV_FSVERITY_SHA512_ALG) {
        close(sha512_fd);
        return 11;
    }
    if (measured.size != MINIOS_LAB_FS_OVL_ADV_FSVERITY_SHA512_BYTES) {
        close(sha512_fd);
        return 11;
    }
    if (memcmp(measured.digest, MINIOS_LAB_FS_OVL_ADV_FSVERITY_SHA512_DIGEST,
               MINIOS_LAB_FS_OVL_ADV_FSVERITY_SHA512_BYTES) != 0) {
        close(sha512_fd);
        return 11;
    }
    if (overlay_read_verity_metadata(sha512_fd, MINIOS_LAB_FS_OVL_ADV_FSVERITY_METADATA_DESCRIPTOR, 0,
                                     sizeof(descriptor),
                                     reinterpret_cast<uint64_t>(descriptor)) != static_cast<long>(sizeof(descriptor))) {
        close(sha512_fd);
        return 32;
    }
    if (descriptor[1] != MINIOS_LAB_FS_OVL_ADV_FSVERITY_SHA512_ALG || descriptor[3] != 0) {
        close(sha512_fd);
        return 32;
    }
    descriptor_data_size = 0;
    for (size_t i = 0; i < sizeof(descriptor_data_size); ++i) {
        descriptor_data_size |= static_cast<uint64_t>(descriptor[8 + i]) << (i * 8);
    }
    if (descriptor_data_size != MINIOS_LAB_FS_OVL_ADV_FSVERITY_DATA_SIZE_SHA512) {
        close(sha512_fd);
        return 32;
    }
    if (memcmp(descriptor + MINIOS_LAB_FS_OVL_ADV_FSVERITY_DESCRIPTOR_ROOT_OFFSET,
               MINIOS_LAB_FS_OVL_ADV_FSVERITY_SHA512_ROOT, MINIOS_LAB_FS_OVL_ADV_FSVERITY_SHA512_BYTES) != 0) {
        close(sha512_fd);
        return 32;
    }
    if (overlay_read_verity_metadata(sha512_fd, MINIOS_LAB_FS_OVL_ADV_FSVERITY_METADATA_MERKLE_TREE, 0, sizeof(merkle),
                                     reinterpret_cast<uint64_t>(merkle)) != static_cast<long>(sizeof(merkle))) {
        close(sha512_fd);
        return 32;
    }
    if (memcmp(merkle, MINIOS_LAB_FS_OVL_ADV_FSVERITY_SHA512_BLOCK_HASH, MINIOS_LAB_FS_OVL_ADV_FSVERITY_SHA512_BYTES) !=
        0) {
        close(sha512_fd);
        return 32;
    }
    if (memcmp(merkle + MINIOS_LAB_FS_OVL_ADV_FSVERITY_SHA512_BYTES, MINIOS_LAB_FS_OVL_ADV_FSVERITY_SHA512_SECOND_HASH,
               MINIOS_LAB_FS_OVL_ADV_FSVERITY_SHA512_BYTES) != 0) {
        close(sha512_fd);
        return 32;
    }
    if (merkle[MINIOS_LAB_FS_OVL_ADV_FSVERITY_SHA512_BYTES * 2] != 0) {
        close(sha512_fd);
        return 32;
    }
    uint8_t signature_readback[MINIOS_LAB_FS_OVL_ADV_FSVERITY_SIGNATURE_SIZE]{};
    if (overlay_read_verity_metadata(sha512_fd, MINIOS_LAB_FS_OVL_ADV_FSVERITY_METADATA_SIGNATURE, 0,
                                     sizeof(signature_readback), reinterpret_cast<uint64_t>(signature_readback)) !=
        static_cast<long>(sizeof(signature_readback))) {
        close(sha512_fd);
        return 33;
    }
    if (memcmp(signature_readback, MINIOS_LAB_FS_OVL_ADV_FSVERITY_SIGNATURE, sizeof(signature_readback)) != 0) {
        close(sha512_fd);
        return 33;
    }
    uint8_t signature_slice[4]{};
    if (overlay_read_verity_metadata(sha512_fd, MINIOS_LAB_FS_OVL_ADV_FSVERITY_METADATA_SIGNATURE, 4,
                                     sizeof(signature_slice), reinterpret_cast<uint64_t>(signature_slice)) !=
        static_cast<long>(sizeof(signature_slice))) {
        close(sha512_fd);
        return 33;
    }
    if (memcmp(signature_slice, MINIOS_LAB_FS_OVL_ADV_FSVERITY_SIGNATURE + 4, sizeof(signature_slice)) != 0) {
        close(sha512_fd);
        return 33;
    }
    if (overlay_read_verity_metadata(sha512_fd, MINIOS_LAB_FS_OVL_ADV_FSVERITY_METADATA_SIGNATURE,
                                     MINIOS_LAB_FS_OVL_ADV_FSVERITY_SIGNATURE_SIZE, 8,
                                     reinterpret_cast<uint64_t>(signature_slice)) != 0) {
        close(sha512_fd);
        return 33;
    }
    if (overlay_read_verity_metadata(sha512_fd, MINIOS_LAB_FS_OVL_ADV_FSVERITY_METADATA_SIGNATURE, 0, 0,
                                     reinterpret_cast<uint64_t>(signature_slice)) != 0) {
        close(sha512_fd);
        return 33;
    }
    errno = 0;
    if (overlay_read_verity_metadata(sha512_fd, MINIOS_LAB_FS_OVL_ADV_FSVERITY_METADATA_SIGNATURE, 0, 4, 1) != -1 ||
        errno != EFAULT) {
        close(sha512_fd);
        return 33;
    }
    uint32_t descriptor_sig_size = 0;
    for (size_t i = 0; i < sizeof(descriptor_sig_size); ++i) {
        descriptor_sig_size |=
            static_cast<uint32_t>(descriptor[MINIOS_LAB_FS_OVL_ADV_FSVERITY_DESCRIPTOR_SIG_SIZE_OFFSET + i]) << (i * 8);
    }
    if (descriptor_sig_size != 0) {
        close(sha512_fd);
        return 33;
    }
    close(sha512_fd);
    if (!overlay_make_dirs(MINIOS_LAB_FS_OVL_ADV_FSVERITY_UPPER, MINIOS_LAB_FS_OVL_ADV_FSVERITY_WORK,
                           MINIOS_LAB_FS_OVL_ADV_FSVERITY_MERGED)) {
        return 12;
    }
    if (!overlay_mount_options(MINIOS_LAB_FS_OVL_ADV_FSVERITY_MERGED, MINIOS_LAB_FS_OVL_ADV_LOWER,
                               MINIOS_LAB_FS_OVL_ADV_FSVERITY_UPPER, MINIOS_LAB_FS_OVL_ADV_FSVERITY_WORK,
                               "verity=on")) {
        return 13;
    }
    if (chmod(MINIOS_LAB_FS_OVL_ADV_FSVERITY_MERGED_SHA256, 0600) != 0) {
        return 14;
    }
    uint8_t metacopy[68]{};
    const auto metacopy_length = getxattr(MINIOS_LAB_FS_OVL_ADV_FSVERITY_UPPER_SHA256, MINIOS_LAB_FS_OVL_ADV_META_XATTR,
                                          metacopy, sizeof(metacopy));
    if (metacopy_length != static_cast<ssize_t>(MINIOS_LAB_FS_OVL_ADV_FSVERITY_METACOPY_HEADER_BYTES +
                                                MINIOS_LAB_FS_OVL_ADV_FSVERITY_SHA256_BYTES)) {
        return 15;
    }
    if (metacopy[0] != 0) {
        return 15;
    }
    if (metacopy[1] != metacopy_length) {
        return 15;
    }
    if (metacopy[2] != 0) {
        return 15;
    }
    if (metacopy[3] != MINIOS_LAB_FS_OVL_ADV_FSVERITY_SHA256_ALG) {
        return 15;
    }
    if (memcmp(metacopy + MINIOS_LAB_FS_OVL_ADV_FSVERITY_METACOPY_HEADER_BYTES,
               MINIOS_LAB_FS_OVL_ADV_FSVERITY_SHA256_DIGEST, MINIOS_LAB_FS_OVL_ADV_FSVERITY_SHA256_BYTES) != 0) {
        return 15;
    }
    if (!overlay_pattern_matches_file(
            MINIOS_LAB_FS_OVL_ADV_FSVERITY_MERGED_SHA256, MINIOS_LAB_FS_OVL_ADV_FSVERITY_SHA256_LENGTH,
            MINIOS_LAB_FS_OVL_ADV_FSVERITY_SHA256_MUL, MINIOS_LAB_FS_OVL_ADV_FSVERITY_SHA256_ADD)) {
        return 16;
    }
    if (syscall(SYS_umount2, MINIOS_LAB_FS_OVL_ADV_FSVERITY_MERGED, 0) != 0) {
        return 17;
    }
    metacopy[4] ^= 0x40;
    if (setxattr(MINIOS_LAB_FS_OVL_ADV_FSVERITY_UPPER_SHA256, MINIOS_LAB_FS_OVL_ADV_META_XATTR, metacopy,
                 static_cast<size_t>(metacopy_length), 0) != 0) {
        return 18;
    }
    if (!overlay_mount_options(MINIOS_LAB_FS_OVL_ADV_FSVERITY_MERGED, MINIOS_LAB_FS_OVL_ADV_LOWER,
                               MINIOS_LAB_FS_OVL_ADV_FSVERITY_UPPER, MINIOS_LAB_FS_OVL_ADV_FSVERITY_WORK,
                               "verity=on")) {
        return 19;
    }
    struct stat info{};
    if (stat(MINIOS_LAB_FS_OVL_ADV_FSVERITY_MERGED_SHA256, &info) != 0) {
        return 20;
    }
    errno = 0;
    if (open(MINIOS_LAB_FS_OVL_ADV_FSVERITY_MERGED_SHA256, O_RDONLY) != -1 || errno != EIO) {
        return 20;
    }
    if (syscall(SYS_umount2, MINIOS_LAB_FS_OVL_ADV_FSVERITY_MERGED, 0) != 0) {
        return 21;
    }
    if (!overlay_make_dirs(MINIOS_LAB_FS_OVL_ADV_FSVERITY_REQUIRE_UPPER, MINIOS_LAB_FS_OVL_ADV_FSVERITY_REQUIRE_WORK,
                           MINIOS_LAB_FS_OVL_ADV_FSVERITY_REQUIRE_MERGED)) {
        return 22;
    }
    if (!overlay_mount_options(MINIOS_LAB_FS_OVL_ADV_FSVERITY_REQUIRE_MERGED, MINIOS_LAB_FS_OVL_ADV_LOWER,
                               MINIOS_LAB_FS_OVL_ADV_FSVERITY_REQUIRE_UPPER,
                               MINIOS_LAB_FS_OVL_ADV_FSVERITY_REQUIRE_WORK, "verity=require")) {
        return 23;
    }
    if (chmod(MINIOS_LAB_FS_OVL_ADV_FSVERITY_MERGED_SHA512, 0600) != 0) {
        return 24;
    }
    const auto require_length = getxattr(MINIOS_LAB_FS_OVL_ADV_FSVERITY_UPPER_SHA512, MINIOS_LAB_FS_OVL_ADV_META_XATTR,
                                         metacopy, sizeof(metacopy));
    if (require_length != static_cast<ssize_t>(MINIOS_LAB_FS_OVL_ADV_FSVERITY_METACOPY_HEADER_BYTES +
                                               MINIOS_LAB_FS_OVL_ADV_FSVERITY_SHA512_BYTES)) {
        return 25;
    }
    if (metacopy[0] != 0) {
        return 25;
    }
    if (metacopy[1] != require_length) {
        return 25;
    }
    if (metacopy[2] != 0) {
        return 25;
    }
    if (metacopy[3] != MINIOS_LAB_FS_OVL_ADV_FSVERITY_SHA512_ALG) {
        return 25;
    }
    if (memcmp(metacopy + MINIOS_LAB_FS_OVL_ADV_FSVERITY_METACOPY_HEADER_BYTES,
               MINIOS_LAB_FS_OVL_ADV_FSVERITY_SHA512_DIGEST, MINIOS_LAB_FS_OVL_ADV_FSVERITY_SHA512_BYTES) != 0) {
        return 25;
    }
    if (!overlay_pattern_matches_file(
            MINIOS_LAB_FS_OVL_ADV_FSVERITY_MERGED_SHA512, MINIOS_LAB_FS_OVL_ADV_FSVERITY_SHA512_LENGTH,
            MINIOS_LAB_FS_OVL_ADV_FSVERITY_SHA512_MUL, MINIOS_LAB_FS_OVL_ADV_FSVERITY_SHA512_ADD)) {
        return 26;
    }
    if (syscall(SYS_umount2, MINIOS_LAB_FS_OVL_ADV_FSVERITY_REQUIRE_MERGED, 0) != 0) {
        return 27;
    }
    return 0;
}

bool overlay_name_to_handle(const char* path, LabFileHandle& handle, int32_t& mount_id) {
    handle = {};
    handle.bytes = sizeof(handle.data);
    mount_id = 0;
    return syscall(SYS_name_to_handle_at, AT_FDCWD, path, &handle, &mount_id, 0) == 0;
}

bool overlay_open_handle(int mount_fd, const LabFileHandle& handle, int flags, int& out_fd) {
    errno = 0;
    const auto fd = syscall(SYS_open_by_handle_at, mount_fd, &handle, flags);
    if (fd < 0) {
        out_fd = -1;
        return false;
    }
    out_fd = static_cast<int>(fd);
    return true;
}

int32_t run_overlay_export_handle_checks() {
    if (!overlay_write_new_file(MINIOS_LAB_FS_OVL_ADV_HANDLE_FILE, 0644, MINIOS_LAB_FS_OVL_ADV_HANDLE_FILE_TEXT)) {
        return 1;
    }
    if (!overlay_write_new_file(MINIOS_LAB_FS_OVL_ADV_HANDLE_PERSIST_FILE, 0644,
                                MINIOS_LAB_FS_OVL_ADV_HANDLE_PERSIST_TEXT)) {
        return 1;
    }
    if (!overlay_write_new_file(MINIOS_LAB_FS_OVL_ADV_HANDLE_UNCOPIED_FILE, 0644,
                                MINIOS_LAB_FS_OVL_ADV_HANDLE_UNCOPIED_TEXT)) {
        return 1;
    }
    if (mkdir(MINIOS_LAB_FS_OVL_ADV_HANDLE_DIR, 0755) != 0) {
        return 1;
    }
    const auto lower_fd = open(MINIOS_LAB_FS_OVL_ADV_LOWER, O_RDONLY | O_DIRECTORY);
    if (lower_fd < 0) {
        return 2;
    }
    LabFileHandle tmpfs_handle{};
    int32_t tmpfs_mount_id = 0;
    if (!overlay_name_to_handle(MINIOS_LAB_FS_OVL_ADV_HANDLE_FILE, tmpfs_handle, tmpfs_mount_id)) {
        close(lower_fd);
        return 3;
    }
    if (tmpfs_handle.bytes != 12 || tmpfs_handle.type != 1) {
        close(lower_fd);
        return 4;
    }
    if (tmpfs_mount_id <= 0) {
        close(lower_fd);
        return 4;
    }
    int32_t second_mount_id = 0;
    LabFileHandle second_handle{};
    if (!overlay_name_to_handle(MINIOS_LAB_FS_OVL_ADV_HANDLE_DIR, second_handle, second_mount_id) ||
        second_mount_id != tmpfs_mount_id) {
        close(lower_fd);
        return 5;
    }
    int opened_fd = -1;
    if (!overlay_open_handle(lower_fd, tmpfs_handle, O_RDONLY, opened_fd)) {
        close(lower_fd);
        return 6;
    }
    char read_buffer[64]{};
    const auto read_count = read(opened_fd, read_buffer, sizeof(read_buffer));
    close(opened_fd);
    if (read_count != static_cast<ssize_t>(strlen(MINIOS_LAB_FS_OVL_ADV_HANDLE_FILE_TEXT)) ||
        strcmp(read_buffer, MINIOS_LAB_FS_OVL_ADV_HANDLE_FILE_TEXT) != 0) {
        close(lower_fd);
        return 7;
    }
    const auto empty_path_fd = open(MINIOS_LAB_FS_OVL_ADV_HANDLE_FILE, O_RDONLY);
    if (empty_path_fd < 0) {
        close(lower_fd);
        return 14;
    }
    LabFileHandle empty_handle{};
    empty_handle.bytes = sizeof(empty_handle.data);
    int32_t empty_mount_id = 0;
    if (syscall(SYS_name_to_handle_at, empty_path_fd, "", &empty_handle, &empty_mount_id,
                MINIOS_LAB_FS_OVL_ADV_HANDLE_AT_EMPTY_PATH) != 0) {
        close(empty_path_fd);
        close(lower_fd);
        return 14;
    }
    if (empty_handle.bytes != tmpfs_handle.bytes || empty_handle.type != tmpfs_handle.type) {
        close(empty_path_fd);
        close(lower_fd);
        return 14;
    }
    if (empty_mount_id != tmpfs_mount_id) {
        close(empty_path_fd);
        close(lower_fd);
        return 14;
    }
    if (memcmp(empty_handle.data, tmpfs_handle.data, tmpfs_handle.bytes) != 0) {
        close(empty_path_fd);
        close(lower_fd);
        return 14;
    }
    errno = 0;
    if (syscall(SYS_name_to_handle_at, empty_path_fd, "", &empty_handle, &empty_mount_id, 0) != -1) {
        close(empty_path_fd);
        close(lower_fd);
        return 14;
    }
    if (errno != ENOENT) {
        close(empty_path_fd);
        close(lower_fd);
        return 14;
    }
    errno = 0;
    if (syscall(SYS_name_to_handle_at, -1, "", &empty_handle, &empty_mount_id,
                MINIOS_LAB_FS_OVL_ADV_HANDLE_AT_EMPTY_PATH) != -1) {
        close(empty_path_fd);
        close(lower_fd);
        return 14;
    }
    if (errno != EBADF) {
        close(empty_path_fd);
        close(lower_fd);
        return 14;
    }
    close(empty_path_fd);
    if (!overlay_open_handle(lower_fd, second_handle, O_RDONLY, opened_fd)) {
        close(lower_fd);
        return 8;
    }
    struct stat info{};
    if (fstat(opened_fd, &info) != 0 || !S_ISDIR(info.st_mode)) {
        close(opened_fd);
        close(lower_fd);
        return 8;
    }
    close(opened_fd);
    LabFileHandle small_handle{};
    small_handle.bytes = MINIOS_LAB_FS_OVL_ADV_HANDLE_SMALL_BYTES;
    int32_t small_mount_id = 0;
    errno = 0;
    if (syscall(SYS_name_to_handle_at, AT_FDCWD, MINIOS_LAB_FS_OVL_ADV_HANDLE_FILE, &small_handle, &small_mount_id,
                0) != -1) {
        close(lower_fd);
        return 9;
    }
    if (errno != EOVERFLOW) {
        close(lower_fd);
        return 9;
    }
    if (small_handle.bytes != tmpfs_handle.bytes) {
        close(lower_fd);
        return 9;
    }
    if (small_handle.type != 255) {
        close(lower_fd);
        return 9;
    }
    if (small_mount_id != tmpfs_mount_id) {
        close(lower_fd);
        return 9;
    }
    if (!overlay_write_new_file(MINIOS_LAB_FS_OVL_ADV_HANDLE_STALE_FILE, 0644,
                                MINIOS_LAB_FS_OVL_ADV_HANDLE_FILE_TEXT)) {
        close(lower_fd);
        return 10;
    }
    LabFileHandle stale_handle{};
    int32_t stale_mount_id = 0;
    if (!overlay_name_to_handle(MINIOS_LAB_FS_OVL_ADV_HANDLE_STALE_FILE, stale_handle, stale_mount_id)) {
        close(lower_fd);
        return 11;
    }
    if (unlink(MINIOS_LAB_FS_OVL_ADV_HANDLE_STALE_FILE) != 0) {
        close(lower_fd);
        return 11;
    }
    errno = 0;
    if (overlay_open_handle(lower_fd, stale_handle, O_RDONLY, opened_fd)) {
        close(lower_fd);
        return 12;
    }
    if (errno != ESTALE) {
        close(lower_fd);
        return 12;
    }
    LabFileHandle corrupt_handle = tmpfs_handle;
    corrupt_handle.data[0] ^= 0x80;
    errno = 0;
    if (overlay_open_handle(lower_fd, corrupt_handle, O_RDONLY, opened_fd)) {
        close(lower_fd);
        return 13;
    }
    if (errno != ESTALE) {
        close(lower_fd);
        return 13;
    }
    close(lower_fd);
    if (!overlay_make_dirs(MINIOS_LAB_FS_OVL_ADV_HANDLE_UPPER, MINIOS_LAB_FS_OVL_ADV_HANDLE_WORK,
                           MINIOS_LAB_FS_OVL_ADV_HANDLE_MERGED)) {
        return 14;
    }
    if (!overlay_mount_options(MINIOS_LAB_FS_OVL_ADV_HANDLE_MERGED, MINIOS_LAB_FS_OVL_ADV_LOWER,
                               MINIOS_LAB_FS_OVL_ADV_HANDLE_UPPER, MINIOS_LAB_FS_OVL_ADV_HANDLE_WORK,
                               "nfs_export=on,redirect_dir=on")) {
        return 15;
    }
    const auto merged_fd = open(MINIOS_LAB_FS_OVL_ADV_HANDLE_MERGED, O_RDONLY | O_DIRECTORY);
    if (merged_fd < 0) {
        return 16;
    }
    LabFileHandle file_handle{};
    int32_t file_mount_id = 0;
    if (!overlay_name_to_handle(MINIOS_LAB_FS_OVL_ADV_HANDLE_MERGED_FILE, file_handle, file_mount_id)) {
        close(merged_fd);
        return 17;
    }
    if (file_handle.bytes != 36 || file_handle.type != 248) {
        close(merged_fd);
        return 18;
    }
    if (file_mount_id <= 0) {
        close(merged_fd);
        return 18;
    }
    int32_t dir_mount_id = 0;
    LabFileHandle dir_handle{};
    if (!overlay_name_to_handle(MINIOS_LAB_FS_OVL_ADV_HANDLE_MERGED_DIR, dir_handle, dir_mount_id) ||
        dir_mount_id != file_mount_id) {
        close(merged_fd);
        return 19;
    }
    LabFileHandle persist_handle{};
    int32_t persist_mount_id = 0;
    if (!overlay_name_to_handle(MINIOS_LAB_FS_OVL_ADV_HANDLE_PERSIST_MERGED_FILE, persist_handle, persist_mount_id)) {
        close(merged_fd);
        return 35;
    }
    if (persist_handle.bytes != 36 || persist_handle.type != 248) {
        close(merged_fd);
        return 35;
    }
    if (persist_mount_id != file_mount_id) {
        close(merged_fd);
        return 35;
    }
    LabFileHandle uncopied_handle{};
    int32_t uncopied_mount_id = 0;
    if (!overlay_name_to_handle(MINIOS_LAB_FS_OVL_ADV_HANDLE_UNCOPIED_MERGED_FILE, uncopied_handle,
                                uncopied_mount_id) ||
        uncopied_mount_id != file_mount_id) {
        close(merged_fd);
        return 36;
    }
    if (uncopied_handle.bytes != 36 || uncopied_handle.type != 248) {
        close(merged_fd);
        return 36;
    }
    if (!overlay_open_handle(merged_fd, file_handle, O_RDONLY, opened_fd)) {
        close(merged_fd);
        return 20;
    }
    memset(read_buffer, 0, sizeof(read_buffer));
    const auto lower_read = read(opened_fd, read_buffer, sizeof(read_buffer));
    close(opened_fd);
    if (lower_read != static_cast<ssize_t>(strlen(MINIOS_LAB_FS_OVL_ADV_HANDLE_FILE_TEXT)) ||
        strcmp(read_buffer, MINIOS_LAB_FS_OVL_ADV_HANDLE_FILE_TEXT) != 0) {
        close(merged_fd);
        return 21;
    }
    const auto write_fd = open(MINIOS_LAB_FS_OVL_ADV_HANDLE_MERGED_FILE, O_WRONLY | O_TRUNC);
    if (write_fd < 0 || !write_text(write_fd, MINIOS_LAB_FS_OVL_ADV_HANDLE_UPDATED_TEXT)) {
        if (write_fd >= 0) {
            close(write_fd);
        }
        close(merged_fd);
        return 22;
    }
    close(write_fd);
    if (!overlay_open_handle(merged_fd, file_handle, O_RDONLY, opened_fd)) {
        close(merged_fd);
        return 23;
    }
    memset(read_buffer, 0, sizeof(read_buffer));
    const auto updated_read = read(opened_fd, read_buffer, sizeof(read_buffer));
    close(opened_fd);
    if (updated_read != static_cast<ssize_t>(strlen(MINIOS_LAB_FS_OVL_ADV_HANDLE_UPDATED_TEXT)) ||
        strcmp(read_buffer, MINIOS_LAB_FS_OVL_ADV_HANDLE_UPDATED_TEXT) != 0) {
        close(merged_fd);
        return 24;
    }
    const auto persist_fd = open(MINIOS_LAB_FS_OVL_ADV_HANDLE_PERSIST_MERGED_FILE, O_WRONLY | O_TRUNC);
    if (persist_fd < 0 || !write_text(persist_fd, MINIOS_LAB_FS_OVL_ADV_HANDLE_PERSIST_UPDATED_TEXT)) {
        if (persist_fd >= 0) {
            close(persist_fd);
        }
        close(merged_fd);
        return 37;
    }
    close(persist_fd);
    if (!mount_marker_matches(MINIOS_LAB_FS_OVL_ADV_HANDLE_PERSIST_MERGED_FILE,
                              MINIOS_LAB_FS_OVL_ADV_HANDLE_PERSIST_UPDATED_TEXT)) {
        close(merged_fd);
        return 37;
    }
    if (!overlay_open_handle(merged_fd, persist_handle, O_RDONLY, opened_fd)) {
        close(merged_fd);
        return 38;
    }
    memset(read_buffer, 0, sizeof(read_buffer));
    const auto persist_read = read(opened_fd, read_buffer, sizeof(read_buffer));
    close(opened_fd);
    if (persist_read != static_cast<ssize_t>(strlen(MINIOS_LAB_FS_OVL_ADV_HANDLE_PERSIST_UPDATED_TEXT)) ||
        strcmp(read_buffer, MINIOS_LAB_FS_OVL_ADV_HANDLE_PERSIST_UPDATED_TEXT) != 0) {
        close(merged_fd);
        return 38;
    }
    if (!overlay_open_handle(merged_fd, dir_handle, O_RDONLY, opened_fd)) {
        close(merged_fd);
        return 25;
    }
    if (fstat(opened_fd, &info) != 0 || !S_ISDIR(info.st_mode)) {
        close(opened_fd);
        close(merged_fd);
        return 25;
    }
    close(opened_fd);
    if (rename(MINIOS_LAB_FS_OVL_ADV_HANDLE_MERGED_DIR, "/tmp/abi/ovl-adv/handle-merged/handle-renamed-dir") != 0) {
        close(merged_fd);
        return 26;
    }
    if (!overlay_open_handle(merged_fd, dir_handle, O_RDONLY, opened_fd)) {
        close(merged_fd);
        return 27;
    }
    if (fstat(opened_fd, &info) != 0 || !S_ISDIR(info.st_mode)) {
        close(opened_fd);
        close(merged_fd);
        return 27;
    }
    close(opened_fd);
    if (unlink(MINIOS_LAB_FS_OVL_ADV_HANDLE_MERGED_FILE) != 0) {
        close(merged_fd);
        return 28;
    }
    errno = 0;
    if (overlay_open_handle(merged_fd, file_handle, O_RDONLY, opened_fd)) {
        close(merged_fd);
        return 29;
    }
    if (errno != ESTALE) {
        close(merged_fd);
        return 29;
    }
    close(merged_fd);
    if (syscall(SYS_umount2, MINIOS_LAB_FS_OVL_ADV_HANDLE_MERGED, 0) != 0) {
        return 30;
    }
    if (mkdir(MINIOS_LAB_FS_OVL_ADV_HANDLE_REMOUNT, 0755) != 0) {
        return 39;
    }
    if (!overlay_mount_options(MINIOS_LAB_FS_OVL_ADV_HANDLE_REMOUNT, MINIOS_LAB_FS_OVL_ADV_LOWER,
                               MINIOS_LAB_FS_OVL_ADV_HANDLE_UPPER, MINIOS_LAB_FS_OVL_ADV_HANDLE_WORK,
                               "nfs_export=on,redirect_dir=on")) {
        return 40;
    }
    const auto remount_fd = open(MINIOS_LAB_FS_OVL_ADV_HANDLE_REMOUNT, O_RDONLY | O_DIRECTORY);
    if (remount_fd < 0) {
        return 41;
    }
    if (!overlay_open_handle(remount_fd, dir_handle, O_RDONLY, opened_fd)) {
        close(remount_fd);
        return 42;
    }
    if (fstat(opened_fd, &info) != 0 || !S_ISDIR(info.st_mode)) {
        close(opened_fd);
        close(remount_fd);
        return 42;
    }
    close(opened_fd);
    if (!overlay_open_handle(remount_fd, persist_handle, O_RDONLY, opened_fd)) {
        close(remount_fd);
        return 43;
    }
    memset(read_buffer, 0, sizeof(read_buffer));
    const auto remount_persist_read = read(opened_fd, read_buffer, sizeof(read_buffer));
    close(opened_fd);
    if (remount_persist_read != static_cast<ssize_t>(strlen(MINIOS_LAB_FS_OVL_ADV_HANDLE_PERSIST_UPDATED_TEXT)) ||
        strcmp(read_buffer, MINIOS_LAB_FS_OVL_ADV_HANDLE_PERSIST_UPDATED_TEXT) != 0) {
        close(remount_fd);
        return 43;
    }
    if (!overlay_open_handle(remount_fd, uncopied_handle, O_RDONLY, opened_fd)) {
        close(remount_fd);
        return 44;
    }
    memset(read_buffer, 0, sizeof(read_buffer));
    const auto remount_uncopied_read = read(opened_fd, read_buffer, sizeof(read_buffer));
    close(opened_fd);
    if (remount_uncopied_read != static_cast<ssize_t>(strlen(MINIOS_LAB_FS_OVL_ADV_HANDLE_UNCOPIED_TEXT)) ||
        strcmp(read_buffer, MINIOS_LAB_FS_OVL_ADV_HANDLE_UNCOPIED_TEXT) != 0) {
        close(remount_fd);
        return 44;
    }
    errno = 0;
    if (overlay_open_handle(remount_fd, file_handle, O_RDONLY, opened_fd)) {
        close(remount_fd);
        return 45;
    }
    if (errno != ESTALE) {
        close(remount_fd);
        return 45;
    }
    close(remount_fd);
    if (syscall(SYS_umount2, MINIOS_LAB_FS_OVL_ADV_HANDLE_REMOUNT, 0) != 0) {
        return 46;
    }
    if (!overlay_make_dirs(MINIOS_LAB_FS_OVL_ADV_HANDLE_OFF_UPPER, MINIOS_LAB_FS_OVL_ADV_HANDLE_OFF_WORK,
                           MINIOS_LAB_FS_OVL_ADV_HANDLE_OFF_MERGED)) {
        return 31;
    }
    if (!overlay_mount_options(MINIOS_LAB_FS_OVL_ADV_HANDLE_OFF_MERGED, MINIOS_LAB_FS_OVL_ADV_LOWER,
                               MINIOS_LAB_FS_OVL_ADV_HANDLE_OFF_UPPER, MINIOS_LAB_FS_OVL_ADV_HANDLE_OFF_WORK, "")) {
        return 32;
    }
    errno = 0;
    if (syscall(SYS_name_to_handle_at, AT_FDCWD, MINIOS_LAB_FS_OVL_ADV_HANDLE_OFF_MERGED, &file_handle, &file_mount_id,
                0) != -1) {
        (void)syscall(SYS_umount2, MINIOS_LAB_FS_OVL_ADV_HANDLE_OFF_MERGED, 0);
        return 33;
    }
    if (errno != EOPNOTSUPP) {
        (void)syscall(SYS_umount2, MINIOS_LAB_FS_OVL_ADV_HANDLE_OFF_MERGED, 0);
        return 33;
    }
    if (syscall(SYS_umount2, MINIOS_LAB_FS_OVL_ADV_HANDLE_OFF_MERGED, 0) != 0) {
        return 34;
    }
    return 0;
}

int32_t run_overlay_symlink_checks() {
    if (!overlay_write_new_file(MINIOS_LAB_FS_OVL_ADV_SYMLINK_LOWER_TARGET, 0644,
                                MINIOS_LAB_FS_OVL_ADV_SYMLINK_TARGET_TEXT)) {
        return 1;
    }
    if (symlink(MINIOS_LAB_FS_OVL_ADV_SYMLINK_TARGET_REL, MINIOS_LAB_FS_OVL_ADV_SYMLINK_LOWER_LINK) != 0) {
        return 1;
    }
    if (symlink(MINIOS_LAB_FS_OVL_ADV_SYMLINK_TARGET_REL, MINIOS_LAB_FS_OVL_ADV_SYMLINK_COPY_LOWER) != 0) {
        return 1;
    }
    if (!overlay_make_dirs(MINIOS_LAB_FS_OVL_ADV_SYMLINK_UPPER, MINIOS_LAB_FS_OVL_ADV_SYMLINK_WORK,
                           MINIOS_LAB_FS_OVL_ADV_SYMLINK_MERGED)) {
        return 2;
    }
    if (!overlay_mount_options(MINIOS_LAB_FS_OVL_ADV_SYMLINK_MERGED, MINIOS_LAB_FS_OVL_ADV_LOWER,
                               MINIOS_LAB_FS_OVL_ADV_SYMLINK_UPPER, MINIOS_LAB_FS_OVL_ADV_SYMLINK_WORK,
                               "nfs_export=on,redirect_dir=on")) {
        return 3;
    }
    if (!overlay_path_is_directory(MINIOS_LAB_FS_OVL_ADV_SYMLINK_WORK_INDEX)) {
        (void)syscall(SYS_umount2, MINIOS_LAB_FS_OVL_ADV_SYMLINK_MERGED, 0);
        return 3;
    }
    struct stat info{};
    if (lstat(MINIOS_LAB_FS_OVL_ADV_SYMLINK_MERGED_LOWER, &info) != 0 || !S_ISLNK(info.st_mode)) {
        (void)syscall(SYS_umount2, MINIOS_LAB_FS_OVL_ADV_SYMLINK_MERGED, 0);
        return 4;
    }
    char link_target[MINIOS_LAB_FS_OVL_ADV_SYMLINK_BYTES]{};
    auto link_length = readlink(MINIOS_LAB_FS_OVL_ADV_SYMLINK_MERGED_LOWER, link_target, sizeof(link_target));
    if (link_length != static_cast<ssize_t>(strlen(MINIOS_LAB_FS_OVL_ADV_SYMLINK_TARGET_REL))) {
        (void)syscall(SYS_umount2, MINIOS_LAB_FS_OVL_ADV_SYMLINK_MERGED, 0);
        return 5;
    }
    if (strcmp(link_target, MINIOS_LAB_FS_OVL_ADV_SYMLINK_TARGET_REL) != 0) {
        (void)syscall(SYS_umount2, MINIOS_LAB_FS_OVL_ADV_SYMLINK_MERGED, 0);
        return 5;
    }
    if (stat(MINIOS_LAB_FS_OVL_ADV_SYMLINK_MERGED_LOWER, &info) != 0) {
        (void)syscall(SYS_umount2, MINIOS_LAB_FS_OVL_ADV_SYMLINK_MERGED, 0);
        return 6;
    }
    if (!S_ISREG(info.st_mode)) {
        (void)syscall(SYS_umount2, MINIOS_LAB_FS_OVL_ADV_SYMLINK_MERGED, 0);
        return 6;
    }
    if (!mount_marker_matches(MINIOS_LAB_FS_OVL_ADV_SYMLINK_MERGED_LOWER, MINIOS_LAB_FS_OVL_ADV_SYMLINK_TARGET_TEXT)) {
        (void)syscall(SYS_umount2, MINIOS_LAB_FS_OVL_ADV_SYMLINK_MERGED, 0);
        return 6;
    }
    if (!mount_marker_matches(MINIOS_LAB_FS_OVL_ADV_SYMLINK_MERGED_TARGET, MINIOS_LAB_FS_OVL_ADV_SYMLINK_TARGET_TEXT)) {
        (void)syscall(SYS_umount2, MINIOS_LAB_FS_OVL_ADV_SYMLINK_MERGED, 0);
        return 6;
    }
    if (symlink(MINIOS_LAB_FS_OVL_ADV_SYMLINK_TARGET_REL, MINIOS_LAB_FS_OVL_ADV_SYMLINK_MERGED_NEW) != 0) {
        (void)syscall(SYS_umount2, MINIOS_LAB_FS_OVL_ADV_SYMLINK_MERGED, 0);
        return 7;
    }
    if (lstat(MINIOS_LAB_FS_OVL_ADV_SYMLINK_MERGED_NEW, &info) != 0 || !S_ISLNK(info.st_mode)) {
        (void)syscall(SYS_umount2, MINIOS_LAB_FS_OVL_ADV_SYMLINK_MERGED, 0);
        return 8;
    }
    memset(link_target, 0, sizeof(link_target));
    link_length = readlink(MINIOS_LAB_FS_OVL_ADV_SYMLINK_MERGED_NEW, link_target, sizeof(link_target));
    if (link_length != static_cast<ssize_t>(strlen(MINIOS_LAB_FS_OVL_ADV_SYMLINK_TARGET_REL))) {
        (void)syscall(SYS_umount2, MINIOS_LAB_FS_OVL_ADV_SYMLINK_MERGED, 0);
        return 8;
    }
    if (strcmp(link_target, MINIOS_LAB_FS_OVL_ADV_SYMLINK_TARGET_REL) != 0) {
        (void)syscall(SYS_umount2, MINIOS_LAB_FS_OVL_ADV_SYMLINK_MERGED, 0);
        return 8;
    }
    if (lstat(MINIOS_LAB_FS_OVL_ADV_SYMLINK_UPPER_NEW, &info) != 0 || !S_ISLNK(info.st_mode)) {
        (void)syscall(SYS_umount2, MINIOS_LAB_FS_OVL_ADV_SYMLINK_MERGED, 0);
        return 8;
    }
    if (!mount_marker_matches(MINIOS_LAB_FS_OVL_ADV_SYMLINK_MERGED_NEW, MINIOS_LAB_FS_OVL_ADV_SYMLINK_TARGET_TEXT)) {
        (void)syscall(SYS_umount2, MINIOS_LAB_FS_OVL_ADV_SYMLINK_MERGED, 0);
        return 9;
    }
    errno = 0;
    if (symlink(MINIOS_LAB_FS_OVL_ADV_SYMLINK_TARGET_REL_ALT, MINIOS_LAB_FS_OVL_ADV_SYMLINK_MERGED_NEW) == 0) {
        (void)syscall(SYS_umount2, MINIOS_LAB_FS_OVL_ADV_SYMLINK_MERGED, 0);
        return 10;
    }
    if (errno != EEXIST) {
        (void)syscall(SYS_umount2, MINIOS_LAB_FS_OVL_ADV_SYMLINK_MERGED, 0);
        return 10;
    }
    if (unlink(MINIOS_LAB_FS_OVL_ADV_SYMLINK_MERGED_LOWER) != 0) {
        (void)syscall(SYS_umount2, MINIOS_LAB_FS_OVL_ADV_SYMLINK_MERGED, 0);
        return 11;
    }
    errno = 0;
    if (lstat(MINIOS_LAB_FS_OVL_ADV_SYMLINK_MERGED_LOWER, &info) == 0 || errno != ENOENT) {
        (void)syscall(SYS_umount2, MINIOS_LAB_FS_OVL_ADV_SYMLINK_MERGED, 0);
        return 12;
    }
    if (lstat(MINIOS_LAB_FS_OVL_ADV_SYMLINK_LOWER_LINK, &info) != 0 || !S_ISLNK(info.st_mode)) {
        (void)syscall(SYS_umount2, MINIOS_LAB_FS_OVL_ADV_SYMLINK_MERGED, 0);
        return 13;
    }
    if (symlink(MINIOS_LAB_FS_OVL_ADV_SYMLINK_TARGET_REL_ALT, MINIOS_LAB_FS_OVL_ADV_SYMLINK_MERGED_LOWER) != 0) {
        (void)syscall(SYS_umount2, MINIOS_LAB_FS_OVL_ADV_SYMLINK_MERGED, 0);
        return 14;
    }
    memset(link_target, 0, sizeof(link_target));
    link_length = readlink(MINIOS_LAB_FS_OVL_ADV_SYMLINK_MERGED_LOWER, link_target, sizeof(link_target));
    if (link_length != static_cast<ssize_t>(strlen(MINIOS_LAB_FS_OVL_ADV_SYMLINK_TARGET_REL_ALT))) {
        (void)syscall(SYS_umount2, MINIOS_LAB_FS_OVL_ADV_SYMLINK_MERGED, 0);
        return 15;
    }
    if (strcmp(link_target, MINIOS_LAB_FS_OVL_ADV_SYMLINK_TARGET_REL_ALT) != 0) {
        (void)syscall(SYS_umount2, MINIOS_LAB_FS_OVL_ADV_SYMLINK_MERGED, 0);
        return 15;
    }
    if (stat(MINIOS_LAB_FS_OVL_ADV_SYMLINK_MERGED_LOWER, &info) != 0) {
        (void)syscall(SYS_umount2, MINIOS_LAB_FS_OVL_ADV_SYMLINK_MERGED, 0);
        return 16;
    }
    if (!S_ISREG(info.st_mode)) {
        (void)syscall(SYS_umount2, MINIOS_LAB_FS_OVL_ADV_SYMLINK_MERGED, 0);
        return 16;
    }
    if (unlink(MINIOS_LAB_FS_OVL_ADV_SYMLINK_MERGED_NEW) != 0) {
        (void)syscall(SYS_umount2, MINIOS_LAB_FS_OVL_ADV_SYMLINK_MERGED, 0);
        return 17;
    }
    errno = 0;
    if (lstat(MINIOS_LAB_FS_OVL_ADV_SYMLINK_MERGED_NEW, &info) == 0 || errno != ENOENT) {
        (void)syscall(SYS_umount2, MINIOS_LAB_FS_OVL_ADV_SYMLINK_MERGED, 0);
        return 18;
    }
    if (lstat(MINIOS_LAB_FS_OVL_ADV_SYMLINK_UPPER_NEW, &info) == 0 || errno != ENOENT) {
        (void)syscall(SYS_umount2, MINIOS_LAB_FS_OVL_ADV_SYMLINK_MERGED, 0);
        return 18;
    }
    if (lstat(MINIOS_LAB_FS_OVL_ADV_SYMLINK_COPY_MERGED, &info) != 0) {
        (void)syscall(SYS_umount2, MINIOS_LAB_FS_OVL_ADV_SYMLINK_MERGED, 0);
        return 19;
    }
    if (!S_ISLNK(info.st_mode)) {
        (void)syscall(SYS_umount2, MINIOS_LAB_FS_OVL_ADV_SYMLINK_MERGED, 0);
        return 19;
    }
    LabOverlayDirEntry before_entries[MINIOS_LAB_FS_OVL_ADV_INDEX_MAX_ENTRIES]{};
    size_t before_count = 0;
    if (!overlay_directory_entries(MINIOS_LAB_FS_OVL_ADV_SYMLINK_WORK_INDEX, before_entries,
                                   MINIOS_LAB_FS_OVL_ADV_INDEX_MAX_ENTRIES, before_count)) {
        (void)syscall(SYS_umount2, MINIOS_LAB_FS_OVL_ADV_SYMLINK_MERGED, 0);
        return 20;
    }
    if (lchown(MINIOS_LAB_FS_OVL_ADV_SYMLINK_COPY_MERGED, MINIOS_LAB_FS_OVL_ADV_SYMLINK_COPY_UID,
               MINIOS_LAB_FS_OVL_ADV_SYMLINK_COPY_GID) != 0) {
        (void)syscall(SYS_umount2, MINIOS_LAB_FS_OVL_ADV_SYMLINK_MERGED, 0);
        return 21;
    }
    if (lstat(MINIOS_LAB_FS_OVL_ADV_SYMLINK_COPY_MERGED, &info) != 0) {
        (void)syscall(SYS_umount2, MINIOS_LAB_FS_OVL_ADV_SYMLINK_MERGED, 0);
        return 22;
    }
    if (!S_ISLNK(info.st_mode)) {
        (void)syscall(SYS_umount2, MINIOS_LAB_FS_OVL_ADV_SYMLINK_MERGED, 0);
        return 22;
    }
    if (info.st_uid != MINIOS_LAB_FS_OVL_ADV_SYMLINK_COPY_UID) {
        (void)syscall(SYS_umount2, MINIOS_LAB_FS_OVL_ADV_SYMLINK_MERGED, 0);
        return 22;
    }
    if (info.st_gid != MINIOS_LAB_FS_OVL_ADV_SYMLINK_COPY_GID) {
        (void)syscall(SYS_umount2, MINIOS_LAB_FS_OVL_ADV_SYMLINK_MERGED, 0);
        return 22;
    }
    if (lstat(MINIOS_LAB_FS_OVL_ADV_SYMLINK_COPY_UPPER, &info) != 0) {
        (void)syscall(SYS_umount2, MINIOS_LAB_FS_OVL_ADV_SYMLINK_MERGED, 0);
        return 23;
    }
    if (!S_ISLNK(info.st_mode)) {
        (void)syscall(SYS_umount2, MINIOS_LAB_FS_OVL_ADV_SYMLINK_MERGED, 0);
        return 23;
    }
    if (info.st_uid != MINIOS_LAB_FS_OVL_ADV_SYMLINK_COPY_UID) {
        (void)syscall(SYS_umount2, MINIOS_LAB_FS_OVL_ADV_SYMLINK_MERGED, 0);
        return 23;
    }
    if (info.st_gid != MINIOS_LAB_FS_OVL_ADV_SYMLINK_COPY_GID) {
        (void)syscall(SYS_umount2, MINIOS_LAB_FS_OVL_ADV_SYMLINK_MERGED, 0);
        return 23;
    }
    memset(link_target, 0, sizeof(link_target));
    link_length = readlink(MINIOS_LAB_FS_OVL_ADV_SYMLINK_COPY_UPPER, link_target, sizeof(link_target));
    if (link_length != static_cast<ssize_t>(strlen(MINIOS_LAB_FS_OVL_ADV_SYMLINK_TARGET_REL))) {
        (void)syscall(SYS_umount2, MINIOS_LAB_FS_OVL_ADV_SYMLINK_MERGED, 0);
        return 24;
    }
    if (strcmp(link_target, MINIOS_LAB_FS_OVL_ADV_SYMLINK_TARGET_REL) != 0) {
        (void)syscall(SYS_umount2, MINIOS_LAB_FS_OVL_ADV_SYMLINK_MERGED, 0);
        return 24;
    }
    if (lstat(MINIOS_LAB_FS_OVL_ADV_SYMLINK_COPY_LOWER, &info) != 0) {
        (void)syscall(SYS_umount2, MINIOS_LAB_FS_OVL_ADV_SYMLINK_MERGED, 0);
        return 25;
    }
    if (info.st_uid != 0) {
        (void)syscall(SYS_umount2, MINIOS_LAB_FS_OVL_ADV_SYMLINK_MERGED, 0);
        return 25;
    }
    if (info.st_gid != 0) {
        (void)syscall(SYS_umount2, MINIOS_LAB_FS_OVL_ADV_SYMLINK_MERGED, 0);
        return 25;
    }
    LabOverlayDirEntry entries[MINIOS_LAB_FS_OVL_ADV_INDEX_MAX_ENTRIES]{};
    size_t entry_count = 0;
    if (!overlay_directory_entries(MINIOS_LAB_FS_OVL_ADV_SYMLINK_WORK_INDEX, entries,
                                   MINIOS_LAB_FS_OVL_ADV_INDEX_MAX_ENTRIES, entry_count)) {
        (void)syscall(SYS_umount2, MINIOS_LAB_FS_OVL_ADV_SYMLINK_MERGED, 0);
        return 26;
    }
    size_t new_entries = 0;
    char new_index_name[MINIOS_LAB_FS_OVL_ADV_INDEX_PATH_BYTES]{};
    for (size_t i = 0; i < entry_count; ++i) {
        bool existed = false;
        for (size_t j = 0; j < before_count; ++j) {
            if (strcmp(entries[i].name, before_entries[j].name) == 0) {
                existed = true;
                break;
            }
        }
        if (existed) {
            continue;
        }
        ++new_entries;
        strncpy(new_index_name, entries[i].name, sizeof(new_index_name) - 1);
    }
    if (new_entries != 1) {
        (void)syscall(SYS_umount2, MINIOS_LAB_FS_OVL_ADV_SYMLINK_MERGED, 0);
        return 27;
    }
    if (!overlay_index_name_valid(new_index_name)) {
        (void)syscall(SYS_umount2, MINIOS_LAB_FS_OVL_ADV_SYMLINK_MERGED, 0);
        return 27;
    }
    const auto listener = socket(AF_UNIX, SOCK_STREAM, 0);
    if (listener < 0) {
        (void)syscall(SYS_umount2, MINIOS_LAB_FS_OVL_ADV_SYMLINK_MERGED, 0);
        return 28;
    }
    struct sockaddr_un socket_address{};
    socket_address.sun_family = AF_UNIX;
    strcpy(socket_address.sun_path, MINIOS_LAB_FS_OVL_ADV_SYMLINK_SOCKET_MERGED);
    if (bind(listener, reinterpret_cast<const struct sockaddr*>(&socket_address), sizeof(socket_address)) != 0) {
        close(listener);
        (void)syscall(SYS_umount2, MINIOS_LAB_FS_OVL_ADV_SYMLINK_MERGED, 0);
        return 29;
    }
    if (listen(listener, 1) != 0) {
        close(listener);
        (void)syscall(SYS_umount2, MINIOS_LAB_FS_OVL_ADV_SYMLINK_MERGED, 0);
        return 30;
    }
    if (lstat(MINIOS_LAB_FS_OVL_ADV_SYMLINK_SOCKET_MERGED, &info) != 0) {
        close(listener);
        (void)syscall(SYS_umount2, MINIOS_LAB_FS_OVL_ADV_SYMLINK_MERGED, 0);
        return 31;
    }
    if (!S_ISSOCK(info.st_mode)) {
        close(listener);
        (void)syscall(SYS_umount2, MINIOS_LAB_FS_OVL_ADV_SYMLINK_MERGED, 0);
        return 31;
    }
    if (lstat(MINIOS_LAB_FS_OVL_ADV_SYMLINK_SOCKET_UPPER, &info) != 0) {
        close(listener);
        (void)syscall(SYS_umount2, MINIOS_LAB_FS_OVL_ADV_SYMLINK_MERGED, 0);
        return 31;
    }
    if (!S_ISSOCK(info.st_mode)) {
        close(listener);
        (void)syscall(SYS_umount2, MINIOS_LAB_FS_OVL_ADV_SYMLINK_MERGED, 0);
        return 31;
    }
    const auto client = socket(AF_UNIX, SOCK_STREAM, 0);
    if (client < 0) {
        close(listener);
        (void)syscall(SYS_umount2, MINIOS_LAB_FS_OVL_ADV_SYMLINK_MERGED, 0);
        return 32;
    }
    if (connect(client, reinterpret_cast<const struct sockaddr*>(&socket_address), sizeof(socket_address)) != 0) {
        close(client);
        close(listener);
        (void)syscall(SYS_umount2, MINIOS_LAB_FS_OVL_ADV_SYMLINK_MERGED, 0);
        return 33;
    }
    struct sockaddr_un peer_address{};
    socklen_t peer_length = sizeof(peer_address);
    const auto peer = accept(listener, reinterpret_cast<struct sockaddr*>(&peer_address), &peer_length);
    if (peer < 0) {
        close(client);
        close(listener);
        (void)syscall(SYS_umount2, MINIOS_LAB_FS_OVL_ADV_SYMLINK_MERGED, 0);
        return 34;
    }
    const char socket_byte = MINIOS_LAB_FS_OVL_ADV_SYMLINK_SOCKET_BYTE;
    char received_byte = 0;
    if (write(client, &socket_byte, 1) != 1) {
        close(peer);
        close(client);
        close(listener);
        (void)syscall(SYS_umount2, MINIOS_LAB_FS_OVL_ADV_SYMLINK_MERGED, 0);
        return 35;
    }
    if (read(peer, &received_byte, 1) != 1) {
        close(peer);
        close(client);
        close(listener);
        (void)syscall(SYS_umount2, MINIOS_LAB_FS_OVL_ADV_SYMLINK_MERGED, 0);
        return 35;
    }
    if (received_byte != MINIOS_LAB_FS_OVL_ADV_SYMLINK_SOCKET_BYTE) {
        close(peer);
        close(client);
        close(listener);
        (void)syscall(SYS_umount2, MINIOS_LAB_FS_OVL_ADV_SYMLINK_MERGED, 0);
        return 35;
    }
    close(peer);
    close(client);
    close(listener);
    if (unlink(MINIOS_LAB_FS_OVL_ADV_SYMLINK_SOCKET_MERGED) != 0) {
        (void)syscall(SYS_umount2, MINIOS_LAB_FS_OVL_ADV_SYMLINK_MERGED, 0);
        return 36;
    }
    errno = 0;
    if (lstat(MINIOS_LAB_FS_OVL_ADV_SYMLINK_SOCKET_MERGED, &info) == 0 || errno != ENOENT) {
        (void)syscall(SYS_umount2, MINIOS_LAB_FS_OVL_ADV_SYMLINK_MERGED, 0);
        return 37;
    }
    errno = 0;
    if (lstat(MINIOS_LAB_FS_OVL_ADV_SYMLINK_SOCKET_UPPER, &info) == 0 || errno != ENOENT) {
        (void)syscall(SYS_umount2, MINIOS_LAB_FS_OVL_ADV_SYMLINK_MERGED, 0);
        return 37;
    }
    if (syscall(SYS_umount2, MINIOS_LAB_FS_OVL_ADV_SYMLINK_MERGED, 0) != 0) {
        return 38;
    }
    return 0;
}

int32_t run_overlay_advanced_features() {
    (void)mkdir(MINIOS_LAB_FS_OVL_ADV_BASE, 0755);
    (void)mkdir(MINIOS_LAB_FS_OVL_ADV_LOWER, 0755);
    (void)mkdir(MINIOS_LAB_FS_OVL_ADV_STORAGE, 0755);
    if (!overlay_mount_tmpfs(MINIOS_LAB_FS_OVL_ADV_LOWER)) {
        return 1;
    }
    if (!overlay_mount_tmpfs(MINIOS_LAB_FS_OVL_ADV_STORAGE)) {
        (void)syscall(SYS_umount2, MINIOS_LAB_FS_OVL_ADV_LOWER, 0);
        return 1;
    }
    if (!overlay_make_multi_file(MINIOS_LAB_FS_OVL_ADV_REDIR_LOWER_DIR, "file",
                                 MINIOS_LAB_FS_OVL_ADV_REDIR_FILE_TEXT)) {
        return 2;
    }
    if (!overlay_make_multi_file(MINIOS_LAB_FS_OVL_ADV_REDIR_LOWER_SUB, "nested",
                                 MINIOS_LAB_FS_OVL_ADV_REDIR_NESTED_TEXT)) {
        return 2;
    }
    if (!overlay_write_new_file(MINIOS_LAB_FS_OVL_ADV_META_LOWER_FILE, 0644, MINIOS_LAB_FS_OVL_ADV_META_LOWER_TEXT)) {
        return 2;
    }
    if (mkdir(MINIOS_LAB_FS_OVL_ADV_REDIR_UPPER, 0755) != 0) {
        return 3;
    }
    if (mkdir(MINIOS_LAB_FS_OVL_ADV_REDIR_WORK, 0755) != 0) {
        return 3;
    }
    if (mkdir(MINIOS_LAB_FS_OVL_ADV_REDIR_MERGED, 0755) != 0) {
        return 3;
    }
    if (mkdir(MINIOS_LAB_FS_OVL_ADV_META_UPPER, 0755) != 0) {
        return 3;
    }
    if (mkdir(MINIOS_LAB_FS_OVL_ADV_META_WORK, 0755) != 0) {
        return 3;
    }
    if (mkdir(MINIOS_LAB_FS_OVL_ADV_META_MERGED, 0755) != 0) {
        return 3;
    }
    const auto* const lower = MINIOS_LAB_FS_OVL_ADV_LOWER;
    if (!overlay_mount_options(MINIOS_LAB_FS_OVL_ADV_REDIR_MERGED, lower, MINIOS_LAB_FS_OVL_ADV_REDIR_UPPER,
                               MINIOS_LAB_FS_OVL_ADV_REDIR_WORK, "redirect_dir=on")) {
        return 4;
    }
    if (!mount_marker_matches("/tmp/abi/ovl-adv/redir-merged/redir/file", MINIOS_LAB_FS_OVL_ADV_REDIR_FILE_TEXT)) {
        (void)syscall(SYS_umount2, MINIOS_LAB_FS_OVL_ADV_REDIR_MERGED, 0);
        return 5;
    }
    if (rename(MINIOS_LAB_FS_OVL_ADV_REDIR_OLD, MINIOS_LAB_FS_OVL_ADV_REDIR_MOVED) != 0) {
        (void)syscall(SYS_umount2, MINIOS_LAB_FS_OVL_ADV_REDIR_MERGED, 0);
        return 6;
    }
    struct stat info{};
    if (stat(MINIOS_LAB_FS_OVL_ADV_REDIR_OLD, &info) == 0) {
        (void)syscall(SYS_umount2, MINIOS_LAB_FS_OVL_ADV_REDIR_MERGED, 0);
        return 7;
    }
    if (errno != ENOENT) {
        (void)syscall(SYS_umount2, MINIOS_LAB_FS_OVL_ADV_REDIR_MERGED, 0);
        return 7;
    }
    if (!mount_marker_matches(MINIOS_LAB_FS_OVL_ADV_REDIR_MOVED_FILE, MINIOS_LAB_FS_OVL_ADV_REDIR_FILE_TEXT)) {
        (void)syscall(SYS_umount2, MINIOS_LAB_FS_OVL_ADV_REDIR_MERGED, 0);
        return 8;
    }
    if (!mount_marker_matches(MINIOS_LAB_FS_OVL_ADV_REDIR_MOVED_NESTED, MINIOS_LAB_FS_OVL_ADV_REDIR_NESTED_TEXT)) {
        (void)syscall(SYS_umount2, MINIOS_LAB_FS_OVL_ADV_REDIR_MERGED, 0);
        return 8;
    }
    char redirect_value[64]{};
    const auto redirect_length = getxattr(MINIOS_LAB_FS_OVL_ADV_REDIR_UPPER_MOVED, MINIOS_LAB_FS_OVL_ADV_REDIR_XATTR,
                                          redirect_value, sizeof(redirect_value) - 1);
    if (redirect_length <= 0 || strcmp(redirect_value, MINIOS_LAB_FS_OVL_ADV_REDIR_VALUE) != 0) {
        (void)syscall(SYS_umount2, MINIOS_LAB_FS_OVL_ADV_REDIR_MERGED, 0);
        return 9;
    }
    if (syscall(SYS_umount2, MINIOS_LAB_FS_OVL_ADV_REDIR_MERGED, 0) != 0) {
        return 10;
    }
    if (!overlay_mount_options(MINIOS_LAB_FS_OVL_ADV_REDIR_MERGED, lower, MINIOS_LAB_FS_OVL_ADV_REDIR_UPPER,
                               MINIOS_LAB_FS_OVL_ADV_REDIR_WORK, "redirect_dir=nofollow")) {
        return 11;
    }
    if (stat(MINIOS_LAB_FS_OVL_ADV_REDIR_MOVED, &info) == 0) {
        (void)syscall(SYS_umount2, MINIOS_LAB_FS_OVL_ADV_REDIR_MERGED, 0);
        return 12;
    }
    if (errno != EPERM) {
        (void)syscall(SYS_umount2, MINIOS_LAB_FS_OVL_ADV_REDIR_MERGED, 0);
        return 12;
    }
    if (stat(MINIOS_LAB_FS_OVL_ADV_REDIR_MOVED_FILE, &info) == 0) {
        (void)syscall(SYS_umount2, MINIOS_LAB_FS_OVL_ADV_REDIR_MERGED, 0);
        return 13;
    }
    if (errno != EPERM && errno != ENOENT) {
        (void)syscall(SYS_umount2, MINIOS_LAB_FS_OVL_ADV_REDIR_MERGED, 0);
        return 13;
    }
    if (syscall(SYS_umount2, MINIOS_LAB_FS_OVL_ADV_REDIR_MERGED, 0) != 0) {
        return 14;
    }
    if (!overlay_mount_options(MINIOS_LAB_FS_OVL_ADV_REDIR_MERGED, lower, MINIOS_LAB_FS_OVL_ADV_REDIR_UPPER,
                               MINIOS_LAB_FS_OVL_ADV_REDIR_WORK, "redirect_dir=follow")) {
        return 15;
    }
    if (!mount_marker_matches(MINIOS_LAB_FS_OVL_ADV_REDIR_MOVED_FILE, MINIOS_LAB_FS_OVL_ADV_REDIR_FILE_TEXT)) {
        (void)syscall(SYS_umount2, MINIOS_LAB_FS_OVL_ADV_REDIR_MERGED, 0);
        return 16;
    }
    if (syscall(SYS_umount2, MINIOS_LAB_FS_OVL_ADV_REDIR_MERGED, 0) != 0) {
        return 17;
    }
    if (!overlay_mount_options(MINIOS_LAB_FS_OVL_ADV_META_MERGED, lower, MINIOS_LAB_FS_OVL_ADV_META_UPPER,
                               MINIOS_LAB_FS_OVL_ADV_META_WORK, "metacopy=on,redirect_dir=on")) {
        return 18;
    }
    if (!mount_marker_matches(MINIOS_LAB_FS_OVL_ADV_META_MERGED_FILE, MINIOS_LAB_FS_OVL_ADV_META_LOWER_TEXT)) {
        (void)syscall(SYS_umount2, MINIOS_LAB_FS_OVL_ADV_META_MERGED, 0);
        return 19;
    }
    if (chmod(MINIOS_LAB_FS_OVL_ADV_META_MERGED_FILE, 0640) != 0) {
        (void)syscall(SYS_umount2, MINIOS_LAB_FS_OVL_ADV_META_MERGED, 0);
        return 20;
    }
    if (stat(MINIOS_LAB_FS_OVL_ADV_META_MERGED_FILE, &info) != 0) {
        (void)syscall(SYS_umount2, MINIOS_LAB_FS_OVL_ADV_META_MERGED, 0);
        return 21;
    }
    if ((info.st_mode & 0777) != 0640) {
        (void)syscall(SYS_umount2, MINIOS_LAB_FS_OVL_ADV_META_MERGED, 0);
        return 21;
    }
    if (info.st_size != static_cast<off_t>(strlen(MINIOS_LAB_FS_OVL_ADV_META_LOWER_TEXT))) {
        (void)syscall(SYS_umount2, MINIOS_LAB_FS_OVL_ADV_META_MERGED, 0);
        return 21;
    }
    if (!mount_marker_matches(MINIOS_LAB_FS_OVL_ADV_META_MERGED_FILE, MINIOS_LAB_FS_OVL_ADV_META_LOWER_TEXT)) {
        (void)syscall(SYS_umount2, MINIOS_LAB_FS_OVL_ADV_META_MERGED, 0);
        return 22;
    }
    if (stat(MINIOS_LAB_FS_OVL_ADV_META_UPPER_FILE, &info) != 0) {
        (void)syscall(SYS_umount2, MINIOS_LAB_FS_OVL_ADV_META_MERGED, 0);
        return 23;
    }
    if (info.st_size != static_cast<off_t>(strlen(MINIOS_LAB_FS_OVL_ADV_META_LOWER_TEXT))) {
        (void)syscall(SYS_umount2, MINIOS_LAB_FS_OVL_ADV_META_MERGED, 0);
        return 23;
    }
    if (getxattr(MINIOS_LAB_FS_OVL_ADV_META_UPPER_FILE, MINIOS_LAB_FS_OVL_ADV_META_XATTR, nullptr, 0) < 0) {
        (void)syscall(SYS_umount2, MINIOS_LAB_FS_OVL_ADV_META_MERGED, 0);
        return 24;
    }
    const auto meta_fd = open(MINIOS_LAB_FS_OVL_ADV_META_MERGED_FILE, O_WRONLY | O_TRUNC);
    if (meta_fd < 0) {
        (void)syscall(SYS_umount2, MINIOS_LAB_FS_OVL_ADV_META_MERGED, 0);
        return 25;
    }
    const auto wrote_meta = write_text(meta_fd, MINIOS_LAB_FS_OVL_ADV_META_UPDATED_TEXT);
    close(meta_fd);
    if (!wrote_meta) {
        (void)syscall(SYS_umount2, MINIOS_LAB_FS_OVL_ADV_META_MERGED, 0);
        return 26;
    }
    if (!mount_marker_matches(MINIOS_LAB_FS_OVL_ADV_META_MERGED_FILE, MINIOS_LAB_FS_OVL_ADV_META_UPDATED_TEXT)) {
        (void)syscall(SYS_umount2, MINIOS_LAB_FS_OVL_ADV_META_MERGED, 0);
        return 27;
    }
    if (!mount_marker_matches(MINIOS_LAB_FS_OVL_ADV_META_UPPER_FILE, MINIOS_LAB_FS_OVL_ADV_META_UPDATED_TEXT)) {
        (void)syscall(SYS_umount2, MINIOS_LAB_FS_OVL_ADV_META_MERGED, 0);
        return 28;
    }
    if (getxattr(MINIOS_LAB_FS_OVL_ADV_META_UPPER_FILE, MINIOS_LAB_FS_OVL_ADV_META_XATTR, nullptr, 0) != -1) {
        (void)syscall(SYS_umount2, MINIOS_LAB_FS_OVL_ADV_META_MERGED, 0);
        return 29;
    }
    if (errno != ENODATA) {
        (void)syscall(SYS_umount2, MINIOS_LAB_FS_OVL_ADV_META_MERGED, 0);
        return 29;
    }
    if (syscall(SYS_umount2, MINIOS_LAB_FS_OVL_ADV_META_MERGED, 0) != 0) {
        return 30;
    }
    if (mkdir(MINIOS_LAB_FS_OVL_ADV_DATA_NORMAL, 0755) != 0) {
        return 31;
    }
    if (mkdir(MINIOS_LAB_FS_OVL_ADV_DATA_ONLY, 0755) != 0) {
        return 31;
    }
    if (!overlay_write_new_file(MINIOS_LAB_FS_OVL_ADV_DATA_NORMAL_FILE, 0644, MINIOS_LAB_FS_OVL_ADV_DATA_NORMAL_TEXT)) {
        return 32;
    }
    if (!overlay_write_new_file(MINIOS_LAB_FS_OVL_ADV_DATA_ONLY_FILE, 0644, MINIOS_LAB_FS_OVL_ADV_DATA_ONLY_TEXT)) {
        return 32;
    }
    if (mkdir(MINIOS_LAB_FS_OVL_ADV_DATA_UPPER, 0755) != 0) {
        return 33;
    }
    if (mkdir(MINIOS_LAB_FS_OVL_ADV_DATA_WORK, 0755) != 0) {
        return 33;
    }
    if (mkdir(MINIOS_LAB_FS_OVL_ADV_DATA_MERGED, 0755) != 0) {
        return 33;
    }
    if (!overlay_write_new_file(MINIOS_LAB_FS_OVL_ADV_DATA_NORMAL_REDIRECTED, 0644, "")) {
        return 34;
    }
    if (setxattr(MINIOS_LAB_FS_OVL_ADV_DATA_NORMAL_REDIRECTED, MINIOS_LAB_FS_OVL_ADV_META_XATTR, "", 0, 0) != 0) {
        return 34;
    }
    if (setxattr(MINIOS_LAB_FS_OVL_ADV_DATA_NORMAL_REDIRECTED, MINIOS_LAB_FS_OVL_ADV_REDIR_XATTR,
                 MINIOS_LAB_FS_OVL_ADV_DATA_REDIRECT_VALUE, strlen(MINIOS_LAB_FS_OVL_ADV_DATA_REDIRECT_VALUE),
                 0) != 0) {
        return 34;
    }
    char data_lower[512]{};
    strcpy(data_lower, MINIOS_LAB_FS_OVL_ADV_DATA_NORMAL);
    strcat(data_lower, "::");
    strcat(data_lower, MINIOS_LAB_FS_OVL_ADV_DATA_ONLY);
    if (!overlay_mount_options(MINIOS_LAB_FS_OVL_ADV_DATA_MERGED, data_lower, MINIOS_LAB_FS_OVL_ADV_DATA_UPPER,
                               MINIOS_LAB_FS_OVL_ADV_DATA_WORK, "metacopy=on,redirect_dir=on")) {
        return 35;
    }
    struct stat data_info{};
    if (stat(MINIOS_LAB_FS_OVL_ADV_DATA_MERGED_PAYLOAD, &data_info) == 0) {
        (void)syscall(SYS_umount2, MINIOS_LAB_FS_OVL_ADV_DATA_MERGED, 0);
        return 36;
    }
    if (errno != ENOENT) {
        (void)syscall(SYS_umount2, MINIOS_LAB_FS_OVL_ADV_DATA_MERGED, 0);
        return 36;
    }
    if (!mount_marker_matches(MINIOS_LAB_FS_OVL_ADV_DATA_MERGED_NORMAL, MINIOS_LAB_FS_OVL_ADV_DATA_NORMAL_TEXT)) {
        (void)syscall(SYS_umount2, MINIOS_LAB_FS_OVL_ADV_DATA_MERGED, 0);
        return 37;
    }
    if (!mount_marker_matches(MINIOS_LAB_FS_OVL_ADV_DATA_MERGED_REDIRECTED, MINIOS_LAB_FS_OVL_ADV_DATA_ONLY_TEXT)) {
        (void)syscall(SYS_umount2, MINIOS_LAB_FS_OVL_ADV_DATA_MERGED, 0);
        return 38;
    }
    if (syscall(SYS_umount2, MINIOS_LAB_FS_OVL_ADV_DATA_MERGED, 0) != 0) {
        return 39;
    }
    if (running_minios()) {
        errno = 0;
        if (overlay_mount_options(MINIOS_LAB_FS_OVL_ADV_META_MERGED, lower, MINIOS_LAB_FS_OVL_ADV_META_UPPER,
                                  MINIOS_LAB_FS_OVL_ADV_META_WORK, "metacopy=off,verity=on") ||
            errno != EINVAL) {
            return 40;
        }
        errno = 0;
        if (overlay_mount_options(MINIOS_LAB_FS_OVL_ADV_META_MERGED, lower, MINIOS_LAB_FS_OVL_ADV_META_UPPER,
                                  MINIOS_LAB_FS_OVL_ADV_META_WORK, "userxattr,verity=on") ||
            errno != EINVAL) {
            return 41;
        }
        errno = 0;
        if (overlay_mount_options(MINIOS_LAB_FS_OVL_ADV_META_MERGED, lower, MINIOS_LAB_FS_OVL_ADV_META_UPPER,
                                  MINIOS_LAB_FS_OVL_ADV_META_WORK, "verity=on,redirect_dir=nofollow") ||
            errno != EINVAL) {
            return 42;
        }
        errno = 0;
        if (overlay_mount_options(MINIOS_LAB_FS_OVL_ADV_META_MERGED, lower, MINIOS_LAB_FS_OVL_ADV_META_UPPER,
                                  MINIOS_LAB_FS_OVL_ADV_META_WORK, "verity=bad") ||
            errno != EINVAL) {
            return 43;
        }
    }
    if (!overlay_write_new_file(MINIOS_LAB_FS_OVL_ADV_VERITY_LOWER_FILE, 0644,
                                MINIOS_LAB_FS_OVL_ADV_VERITY_LOWER_TEXT)) {
        return 44;
    }
    if (mkdir(MINIOS_LAB_FS_OVL_ADV_VERITY_UPPER, 0755) != 0) {
        return 44;
    }
    if (mkdir(MINIOS_LAB_FS_OVL_ADV_VERITY_WORK, 0755) != 0) {
        return 44;
    }
    if (mkdir(MINIOS_LAB_FS_OVL_ADV_VERITY_MERGED, 0755) != 0) {
        return 44;
    }
    if (!overlay_mount_options(MINIOS_LAB_FS_OVL_ADV_VERITY_MERGED, lower, MINIOS_LAB_FS_OVL_ADV_VERITY_UPPER,
                               MINIOS_LAB_FS_OVL_ADV_VERITY_WORK, "verity=require")) {
        return 45;
    }
    if (!mount_marker_matches(MINIOS_LAB_FS_OVL_ADV_VERITY_MERGED_FILE, MINIOS_LAB_FS_OVL_ADV_VERITY_LOWER_TEXT)) {
        (void)syscall(SYS_umount2, MINIOS_LAB_FS_OVL_ADV_VERITY_MERGED, 0);
        return 46;
    }
    if (chmod(MINIOS_LAB_FS_OVL_ADV_VERITY_MERGED_FILE, 0600) != 0) {
        (void)syscall(SYS_umount2, MINIOS_LAB_FS_OVL_ADV_VERITY_MERGED, 0);
        return 47;
    }
    if (!mount_marker_matches(MINIOS_LAB_FS_OVL_ADV_VERITY_MERGED_FILE, MINIOS_LAB_FS_OVL_ADV_VERITY_LOWER_TEXT)) {
        (void)syscall(SYS_umount2, MINIOS_LAB_FS_OVL_ADV_VERITY_MERGED, 0);
        return 48;
    }
    if (!mount_marker_matches(MINIOS_LAB_FS_OVL_ADV_VERITY_UPPER_FILE, MINIOS_LAB_FS_OVL_ADV_VERITY_LOWER_TEXT)) {
        (void)syscall(SYS_umount2, MINIOS_LAB_FS_OVL_ADV_VERITY_MERGED, 0);
        return 49;
    }
    errno = 0;
    if (getxattr(MINIOS_LAB_FS_OVL_ADV_VERITY_UPPER_FILE, MINIOS_LAB_FS_OVL_ADV_META_XATTR, nullptr, 0) != -1 ||
        errno != ENODATA) {
        (void)syscall(SYS_umount2, MINIOS_LAB_FS_OVL_ADV_VERITY_MERGED, 0);
        return 50;
    }
    if (syscall(SYS_umount2, MINIOS_LAB_FS_OVL_ADV_VERITY_MERGED, 0) != 0) {
        return 51;
    }
    if (!overlay_write_new_file(MINIOS_LAB_FS_OVL_ADV_VERITY_ON_LOWER_FILE, 0644,
                                MINIOS_LAB_FS_OVL_ADV_VERITY_ON_LOWER_TEXT)) {
        return 52;
    }
    if (mkdir(MINIOS_LAB_FS_OVL_ADV_VERITY_ON_UPPER, 0755) != 0) {
        return 52;
    }
    if (mkdir(MINIOS_LAB_FS_OVL_ADV_VERITY_ON_WORK, 0755) != 0) {
        return 52;
    }
    if (mkdir(MINIOS_LAB_FS_OVL_ADV_VERITY_ON_MERGED, 0755) != 0) {
        return 52;
    }
    if (!overlay_mount_options(MINIOS_LAB_FS_OVL_ADV_VERITY_ON_MERGED, lower, MINIOS_LAB_FS_OVL_ADV_VERITY_ON_UPPER,
                               MINIOS_LAB_FS_OVL_ADV_VERITY_ON_WORK, "verity=on")) {
        return 53;
    }
    if (!mount_marker_matches(MINIOS_LAB_FS_OVL_ADV_VERITY_ON_MERGED_FILE,
                              MINIOS_LAB_FS_OVL_ADV_VERITY_ON_LOWER_TEXT)) {
        (void)syscall(SYS_umount2, MINIOS_LAB_FS_OVL_ADV_VERITY_ON_MERGED, 0);
        return 54;
    }
    if (chmod(MINIOS_LAB_FS_OVL_ADV_VERITY_ON_MERGED_FILE, 0600) != 0) {
        (void)syscall(SYS_umount2, MINIOS_LAB_FS_OVL_ADV_VERITY_ON_MERGED, 0);
        return 55;
    }
    if (!mount_marker_matches(MINIOS_LAB_FS_OVL_ADV_VERITY_ON_MERGED_FILE,
                              MINIOS_LAB_FS_OVL_ADV_VERITY_ON_LOWER_TEXT)) {
        (void)syscall(SYS_umount2, MINIOS_LAB_FS_OVL_ADV_VERITY_ON_MERGED, 0);
        return 56;
    }
    if (stat(MINIOS_LAB_FS_OVL_ADV_VERITY_ON_UPPER_FILE, &info) != 0) {
        (void)syscall(SYS_umount2, MINIOS_LAB_FS_OVL_ADV_VERITY_ON_MERGED, 0);
        return 57;
    }
    if (info.st_size != static_cast<off_t>(strlen(MINIOS_LAB_FS_OVL_ADV_VERITY_ON_LOWER_TEXT))) {
        (void)syscall(SYS_umount2, MINIOS_LAB_FS_OVL_ADV_VERITY_ON_MERGED, 0);
        return 57;
    }
    if (getxattr(MINIOS_LAB_FS_OVL_ADV_VERITY_ON_UPPER_FILE, MINIOS_LAB_FS_OVL_ADV_META_XATTR, nullptr, 0) != 0) {
        (void)syscall(SYS_umount2, MINIOS_LAB_FS_OVL_ADV_VERITY_ON_MERGED, 0);
        return 58;
    }
    if (syscall(SYS_umount2, MINIOS_LAB_FS_OVL_ADV_VERITY_ON_MERGED, 0) != 0) {
        return 59;
    }
    if (!overlay_mount_options(MINIOS_LAB_FS_OVL_ADV_VERITY_ON_MERGED, lower, MINIOS_LAB_FS_OVL_ADV_VERITY_ON_UPPER,
                               MINIOS_LAB_FS_OVL_ADV_VERITY_ON_WORK, "verity=require")) {
        return 60;
    }
    if (stat(MINIOS_LAB_FS_OVL_ADV_VERITY_ON_MERGED_FILE, &info) != 0) {
        (void)syscall(SYS_umount2, MINIOS_LAB_FS_OVL_ADV_VERITY_ON_MERGED, 0);
        return 61;
    }
    errno = 0;
    if (open(MINIOS_LAB_FS_OVL_ADV_VERITY_ON_MERGED_FILE, O_RDONLY) != -1 || errno != EIO) {
        (void)syscall(SYS_umount2, MINIOS_LAB_FS_OVL_ADV_VERITY_ON_MERGED, 0);
        return 61;
    }
    if (syscall(SYS_umount2, MINIOS_LAB_FS_OVL_ADV_VERITY_ON_MERGED, 0) != 0) {
        return 62;
    }
    const uint8_t invalid_metacopy[5] = {MINIOS_LAB_FS_OVL_ADV_VERITY_BAD_VERSION, 5, 0, 0, 0};
    if (setxattr(MINIOS_LAB_FS_OVL_ADV_VERITY_ON_UPPER_FILE, MINIOS_LAB_FS_OVL_ADV_META_XATTR, invalid_metacopy,
                 sizeof(invalid_metacopy), 0) != 0) {
        return 63;
    }
    if (!overlay_mount_options(MINIOS_LAB_FS_OVL_ADV_VERITY_ON_MERGED, lower, MINIOS_LAB_FS_OVL_ADV_VERITY_ON_UPPER,
                               MINIOS_LAB_FS_OVL_ADV_VERITY_ON_WORK, "verity=on")) {
        return 64;
    }
    if (stat(MINIOS_LAB_FS_OVL_ADV_VERITY_ON_MERGED_FILE, &info) != 0) {
        (void)syscall(SYS_umount2, MINIOS_LAB_FS_OVL_ADV_VERITY_ON_MERGED, 0);
        return 65;
    }
    errno = 0;
    if (open(MINIOS_LAB_FS_OVL_ADV_VERITY_ON_MERGED_FILE, O_RDONLY) != -1 || errno != EIO) {
        (void)syscall(SYS_umount2, MINIOS_LAB_FS_OVL_ADV_VERITY_ON_MERGED, 0);
        return 65;
    }
    if (syscall(SYS_umount2, MINIOS_LAB_FS_OVL_ADV_VERITY_ON_MERGED, 0) != 0) {
        return 66;
    }
    const auto index_result = run_overlay_index_checks();
    if (index_result) {
        return 67 + index_result;
    }
    const auto option_result = run_overlay_option_checks();
    if (option_result) {
        return 100 + option_result;
    }
    const auto layer_option_result = run_overlay_layer_option_checks();
    if (layer_option_result) {
        return 200 + layer_option_result;
    }
    const auto fsverity_result = run_overlay_fsverity_checks();
    if (fsverity_result) {
        return 230 + fsverity_result;
    }
    const auto handle_result = run_overlay_export_handle_checks();
    if (handle_result) {
        return 260 + handle_result;
    }
    const auto symlink_result = run_overlay_symlink_checks();
    if (symlink_result) {
        return 300 + symlink_result;
    }
    (void)syscall(SYS_umount2, MINIOS_LAB_FS_OVL_ADV_STORAGE, 0);
    (void)syscall(SYS_umount2, MINIOS_LAB_FS_OVL_ADV_LOWER, 0);
    return 0;
}

int32_t userns_overlay_checks() {
    constexpr char MINIOS_LAB_FS_USERNS_OVL_ACL_NAME[] = "system.posix_acl_access";
    constexpr char MINIOS_LAB_FS_USERNS_OVL_CAP_NAME[] = "security.capability";
    constexpr uint16_t MINIOS_LAB_FS_USERNS_OVL_ACL_USER_OBJ = 0x01;
    constexpr uint16_t MINIOS_LAB_FS_USERNS_OVL_ACL_USER = 0x02;
    constexpr uint16_t MINIOS_LAB_FS_USERNS_OVL_ACL_GROUP_OBJ = 0x04;
    constexpr uint16_t MINIOS_LAB_FS_USERNS_OVL_ACL_MASK = 0x10;
    constexpr uint16_t MINIOS_LAB_FS_USERNS_OVL_ACL_OTHER = 0x20;
    constexpr uint32_t MINIOS_LAB_FS_USERNS_OVL_ACL_SPECIAL = 0xFFFFFFFFU;
    if (mkdir(MINIOS_LAB_FS_USERNS_OVL_LOWER, 0755) != 0) {
        return 1;
    }
    if (mkdir(MINIOS_LAB_FS_USERNS_OVL_STORAGE, 0755) != 0) {
        return 1;
    }
    if (mkdir(MINIOS_LAB_FS_USERNS_OVL_MERGED, 0755) != 0) {
        return 1;
    }
    if (!overlay_mount_tmpfs(MINIOS_LAB_FS_USERNS_OVL_LOWER)) {
        return 2;
    }
    if (!overlay_mount_tmpfs(MINIOS_LAB_FS_USERNS_OVL_STORAGE)) {
        return 2;
    }
    if (mkdir(MINIOS_LAB_FS_USERNS_OVL_UPPER, 0755) != 0) {
        return 2;
    }
    if (mkdir(MINIOS_LAB_FS_USERNS_OVL_WORK, 0755) != 0) {
        return 2;
    }
    char options[512]{};
    strcpy(options, "lowerdir=");
    strcat(options, MINIOS_LAB_FS_USERNS_OVL_LOWER);
    strcat(options, ",upperdir=");
    strcat(options, MINIOS_LAB_FS_USERNS_OVL_UPPER);
    strcat(options, ",workdir=");
    strcat(options, MINIOS_LAB_FS_USERNS_OVL_WORK);
    strcat(options, ",userxattr");
    if (syscall(SYS_mount, "overlay", MINIOS_LAB_FS_USERNS_OVL_MERGED, "overlay", 0, options) != 0) {
        return 3;
    }
    struct stat info{};
    if (stat(MINIOS_LAB_FS_USERNS_OVL_MERGED, &info) != 0) {
        return 4;
    }
    if (!S_ISDIR(info.st_mode)) {
        return 4;
    }
    if (info.st_uid != 0) {
        return 4;
    }
    if (info.st_gid != 0) {
        return 4;
    }
    if (!overlay_write_new_file(MINIOS_LAB_FS_USERNS_OVL_LOWER_META, 0440, MINIOS_LAB_FS_USERNS_OVL_META_TEXT)) {
        return 5;
    }
    if (chmod(MINIOS_LAB_FS_USERNS_OVL_LOWER_META, 0440) != 0) {
        return 6;
    }
    if (chown(MINIOS_LAB_FS_USERNS_OVL_LOWER_META, 2, 2) != 0) {
        return 6;
    }
    if (!overlay_file_stat_matches(MINIOS_LAB_FS_USERNS_OVL_MERGED_META, 2, 2, 0440)) {
        return 7;
    }
    if (!mount_marker_matches(MINIOS_LAB_FS_USERNS_OVL_MERGED_META, MINIOS_LAB_FS_USERNS_OVL_META_TEXT)) {
        return 8;
    }
    if (!overlay_write_new_file(MINIOS_LAB_FS_USERNS_OVL_LOWER_COPY, 0750, MINIOS_LAB_FS_USERNS_OVL_COPY_LOWER_TEXT)) {
        return 9;
    }
    if (chmod(MINIOS_LAB_FS_USERNS_OVL_LOWER_COPY, 0750) != 0) {
        return 10;
    }
    if (chown(MINIOS_LAB_FS_USERNS_OVL_LOWER_COPY, 2, 2) != 0) {
        return 10;
    }
    if (setxattr(MINIOS_LAB_FS_USERNS_OVL_LOWER_COPY, MINIOS_LAB_FS_USERNS_OVL_NOTE_NAME,
                 MINIOS_LAB_FS_USERNS_OVL_NOTE_TEXT, strlen(MINIOS_LAB_FS_USERNS_OVL_NOTE_TEXT), 0) != 0) {
        return 10;
    }
    static uint8_t overlay_large_value[MINIOS_LAB_FS_USERNS_OVL_LARGE_BYTES];
    static uint8_t overlay_large_read[MINIOS_LAB_FS_USERNS_OVL_LARGE_BYTES];
    for (size_t i = 0; i < MINIOS_LAB_FS_USERNS_OVL_LARGE_BYTES; ++i) {
        overlay_large_value[i] = static_cast<uint8_t>((i * 17U + 3U) & 0xFFU);
    }
    if (setxattr(MINIOS_LAB_FS_USERNS_OVL_LOWER_COPY, MINIOS_LAB_FS_USERNS_OVL_LARGE_NAME, overlay_large_value,
                 sizeof(overlay_large_value), 0) != 0) {
        return 10;
    }
    auto fd = open(MINIOS_LAB_FS_USERNS_OVL_MERGED_COPY, O_RDWR | O_TRUNC);
    if (fd < 0) {
        return 11;
    }
    if (!write_text(fd, MINIOS_LAB_FS_USERNS_OVL_COPY_UPPER_TEXT)) {
        close(fd);
        return 12;
    }
    close(fd);
    if (!overlay_file_stat_matches(MINIOS_LAB_FS_USERNS_OVL_MERGED_COPY, 2, 2, 0750)) {
        return 13;
    }
    if (!overlay_file_stat_matches(MINIOS_LAB_FS_USERNS_OVL_UPPER_COPY, 2, 2, 0750)) {
        return 14;
    }
    if (!mount_marker_matches(MINIOS_LAB_FS_USERNS_OVL_UPPER_COPY, MINIOS_LAB_FS_USERNS_OVL_COPY_UPPER_TEXT)) {
        return 14;
    }
    char note[64]{};
    const auto note_length =
        getxattr(MINIOS_LAB_FS_USERNS_OVL_MERGED_COPY, MINIOS_LAB_FS_USERNS_OVL_NOTE_NAME, note, sizeof(note));
    if (note_length != static_cast<ssize_t>(strlen(MINIOS_LAB_FS_USERNS_OVL_NOTE_TEXT))) {
        return 15;
    }
    if (strcmp(note, MINIOS_LAB_FS_USERNS_OVL_NOTE_TEXT) != 0) {
        return 15;
    }
    memset(overlay_large_read, 0, sizeof(overlay_large_read));
    if (getxattr(MINIOS_LAB_FS_USERNS_OVL_MERGED_COPY, MINIOS_LAB_FS_USERNS_OVL_LARGE_NAME, overlay_large_read,
                 sizeof(overlay_large_read)) != static_cast<ssize_t>(sizeof(overlay_large_value)) ||
        memcmp(overlay_large_read, overlay_large_value, sizeof(overlay_large_value)) != 0) {
        return 40;
    }
    memset(overlay_large_read, 0, sizeof(overlay_large_read));
    if (getxattr(MINIOS_LAB_FS_USERNS_OVL_UPPER_COPY, MINIOS_LAB_FS_USERNS_OVL_LARGE_NAME, overlay_large_read,
                 sizeof(overlay_large_read)) != static_cast<ssize_t>(sizeof(overlay_large_value)) ||
        memcmp(overlay_large_read, overlay_large_value, sizeof(overlay_large_value)) != 0) {
        return 41;
    }
    for (size_t i = 0; i < MINIOS_LAB_FS_USERNS_OVL_LARGE_BYTES; ++i) {
        overlay_large_value[i] = static_cast<uint8_t>((i * 29U + 7U) & 0xFFU);
    }
    if (setxattr(MINIOS_LAB_FS_USERNS_OVL_MERGED_COPY, MINIOS_LAB_FS_USERNS_OVL_LARGE_NAME, overlay_large_value,
                 sizeof(overlay_large_value), 0) != 0) {
        return 42;
    }
    memset(overlay_large_read, 0, sizeof(overlay_large_read));
    if (getxattr(MINIOS_LAB_FS_USERNS_OVL_MERGED_COPY, MINIOS_LAB_FS_USERNS_OVL_LARGE_NAME, overlay_large_read,
                 sizeof(overlay_large_read)) != static_cast<ssize_t>(sizeof(overlay_large_value)) ||
        memcmp(overlay_large_read, overlay_large_value, sizeof(overlay_large_value)) != 0) {
        return 42;
    }
    memset(overlay_large_read, 0, sizeof(overlay_large_read));
    if (getxattr(MINIOS_LAB_FS_USERNS_OVL_UPPER_COPY, MINIOS_LAB_FS_USERNS_OVL_LARGE_NAME, overlay_large_read,
                 sizeof(overlay_large_read)) != static_cast<ssize_t>(sizeof(overlay_large_value)) ||
        memcmp(overlay_large_read, overlay_large_value, sizeof(overlay_large_value)) != 0) {
        return 43;
    }
    if (chmod(MINIOS_LAB_FS_USERNS_OVL_MERGED_COPY, 0700) != 0) {
        return 16;
    }
    if (!overlay_file_stat_matches(MINIOS_LAB_FS_USERNS_OVL_UPPER_COPY, 2, 2, 0700)) {
        return 16;
    }
    fd = open(MINIOS_LAB_FS_USERNS_OVL_MERGED_ACL, O_CREAT | O_RDWR | O_TRUNC, 0600);
    if (fd < 0) {
        return 17;
    }
    close(fd);
    const LabAclEntry acl[] = {{MINIOS_LAB_FS_USERNS_OVL_ACL_USER_OBJ, 6, MINIOS_LAB_FS_USERNS_OVL_ACL_SPECIAL},
                               {MINIOS_LAB_FS_USERNS_OVL_ACL_USER, 4, 2},
                               {MINIOS_LAB_FS_USERNS_OVL_ACL_GROUP_OBJ, 0, MINIOS_LAB_FS_USERNS_OVL_ACL_SPECIAL},
                               {MINIOS_LAB_FS_USERNS_OVL_ACL_MASK, 4, MINIOS_LAB_FS_USERNS_OVL_ACL_SPECIAL},
                               {MINIOS_LAB_FS_USERNS_OVL_ACL_OTHER, 0, MINIOS_LAB_FS_USERNS_OVL_ACL_SPECIAL}};
    uint8_t acl_buffer[128]{};
    size_t acl_length = 0;
    encode_acl(acl, sizeof(acl) / sizeof(acl[0]), acl_buffer, acl_length);
    if (setxattr(MINIOS_LAB_FS_USERNS_OVL_MERGED_ACL, MINIOS_LAB_FS_USERNS_OVL_ACL_NAME, acl_buffer, acl_length, 0) !=
        0) {
        return 18;
    }
    uint8_t acl_read[128]{};
    if (getxattr(MINIOS_LAB_FS_USERNS_OVL_MERGED_ACL, MINIOS_LAB_FS_USERNS_OVL_ACL_NAME, acl_read, sizeof(acl_read)) !=
            static_cast<ssize_t>(acl_length) ||
        memcmp(acl_read, acl_buffer, acl_length) != 0) {
        return 19;
    }
    memset(acl_read, 0, sizeof(acl_read));
    if (getxattr(MINIOS_LAB_FS_USERNS_OVL_UPPER_ACL, MINIOS_LAB_FS_USERNS_OVL_ACL_NAME, acl_read, sizeof(acl_read)) !=
            static_cast<ssize_t>(acl_length) ||
        memcmp(acl_read, acl_buffer, acl_length) != 0) {
        return 20;
    }
    fd = open(MINIOS_LAB_FS_USERNS_OVL_LOWER_ACL, O_CREAT | O_RDWR | O_TRUNC, 0600);
    if (fd < 0) {
        return 21;
    }
    close(fd);
    encode_acl(acl, sizeof(acl) / sizeof(acl[0]), acl_buffer, acl_length);
    if (setxattr(MINIOS_LAB_FS_USERNS_OVL_LOWER_ACL, MINIOS_LAB_FS_USERNS_OVL_ACL_NAME, acl_buffer, acl_length, 0) !=
        0) {
        return 22;
    }
    memset(acl_read, 0, sizeof(acl_read));
    if (getxattr(MINIOS_LAB_FS_USERNS_OVL_MERGED_LOWER_ACL, MINIOS_LAB_FS_USERNS_OVL_ACL_NAME, acl_read,
                 sizeof(acl_read)) != static_cast<ssize_t>(acl_length) ||
        memcmp(acl_read, acl_buffer, acl_length) != 0) {
        return 23;
    }
    const LabAclEntry unmapped_acl[] = {
        {MINIOS_LAB_FS_USERNS_OVL_ACL_USER_OBJ, 6, MINIOS_LAB_FS_USERNS_OVL_ACL_SPECIAL},
        {MINIOS_LAB_FS_USERNS_OVL_ACL_USER, 4, 3},
        {MINIOS_LAB_FS_USERNS_OVL_ACL_GROUP_OBJ, 0, MINIOS_LAB_FS_USERNS_OVL_ACL_SPECIAL},
        {MINIOS_LAB_FS_USERNS_OVL_ACL_MASK, 4, MINIOS_LAB_FS_USERNS_OVL_ACL_SPECIAL},
        {MINIOS_LAB_FS_USERNS_OVL_ACL_OTHER, 0, MINIOS_LAB_FS_USERNS_OVL_ACL_SPECIAL}};
    encode_acl(unmapped_acl, sizeof(unmapped_acl) / sizeof(unmapped_acl[0]), acl_buffer, acl_length);
    if (setxattr(MINIOS_LAB_FS_USERNS_OVL_MERGED_ACL, MINIOS_LAB_FS_USERNS_OVL_ACL_NAME, acl_buffer, acl_length, 0) !=
            -1 ||
        errno != EINVAL) {
        return 24;
    }
    const auto worker_result = userns_overlay_worker_check();
    if (worker_result != 0) {
        return 30 + worker_result;
    }
    if (!copy_file_with_mode("/musl", MINIOS_LAB_FS_USERNS_OVL_LOWER_EXEC, 0755)) {
        return 25;
    }
    LabFileCapData lower_capability{};
    lower_capability.magic_etc = MINIOS_LAB_FS_CAP_V2_EFFECTIVE_MAGIC;
    lower_capability.permitted_low = MINIOS_LAB_FS_CAP_DAC_OVERRIDE;
    if (setxattr(MINIOS_LAB_FS_USERNS_OVL_LOWER_EXEC, MINIOS_LAB_FS_USERNS_OVL_CAP_NAME, &lower_capability, 20, 0) !=
        0) {
        return 26;
    }
    const auto lower_exec_result = run_userns_fs_exec(MINIOS_LAB_FS_USERNS_OVL_MERGED_LOWER_EXEC, 2, "userns-cap");
    if (lower_exec_result != 0) {
        return 140 + lower_exec_result;
    }
    if (!copy_file_with_mode("/musl", MINIOS_LAB_FS_USERNS_OVL_MERGED_EXEC, 0755)) {
        return 27;
    }
    LabFileCapData capability{};
    capability.magic_etc = MINIOS_LAB_FS_CAP_V2_EFFECTIVE_MAGIC;
    capability.permitted_low = MINIOS_LAB_FS_CAP_DAC_OVERRIDE;
    if (setxattr(MINIOS_LAB_FS_USERNS_OVL_MERGED_EXEC, MINIOS_LAB_FS_USERNS_OVL_CAP_NAME, &capability, 20, 0) != 0) {
        return 23;
    }
    uint8_t capability_read[32]{};
    if (getxattr(MINIOS_LAB_FS_USERNS_OVL_MERGED_EXEC, MINIOS_LAB_FS_USERNS_OVL_CAP_NAME, capability_read,
                 sizeof(capability_read)) != 20) {
        return 24;
    }
    uint32_t capability_magic = 0;
    uint32_t capability_permitted = 0;
    memcpy(&capability_magic, capability_read, sizeof(capability_magic));
    memcpy(&capability_permitted, capability_read + 4, sizeof(capability_permitted));
    if (capability_magic != MINIOS_LAB_FS_CAP_V2_EFFECTIVE_MAGIC ||
        (capability_permitted & MINIOS_LAB_FS_CAP_DAC_OVERRIDE) == 0) {
        return 25;
    }
    const auto exec_result = run_userns_fs_exec(MINIOS_LAB_FS_USERNS_OVL_MERGED_EXEC, 2, "userns-cap");
    if (exec_result != 0) {
        return 100 + exec_result;
    }
    capability.magic_etc = MINIOS_LAB_FS_CAP_EFFECTIVE_MAGIC;
    capability.root_id = 2;
    if (setxattr(MINIOS_LAB_FS_USERNS_OVL_MERGED_EXEC, MINIOS_LAB_FS_USERNS_OVL_CAP_NAME, &capability,
                 sizeof(capability), 0) != 0) {
        return 26;
    }
    memset(capability_read, 0, sizeof(capability_read));
    if (getxattr(MINIOS_LAB_FS_USERNS_OVL_MERGED_EXEC, MINIOS_LAB_FS_USERNS_OVL_CAP_NAME, capability_read,
                 sizeof(capability_read)) != 24) {
        return 27;
    }
    uint32_t root_id = 0;
    memcpy(&root_id, capability_read + 20, sizeof(root_id));
    if (root_id != 2) {
        return 28;
    }
    const auto no_cap_result = run_userns_fs_exec(MINIOS_LAB_FS_USERNS_OVL_MERGED_EXEC, 2, "userns-nocap");
    if (no_cap_result != 0) {
        return 120 + no_cap_result;
    }
    if (syscall(SYS_umount2, MINIOS_LAB_FS_USERNS_OVL_MERGED, 0) != 0) {
        return 29;
    }
    if (open(MINIOS_LAB_FS_USERNS_OVL_MERGED_META, O_RDONLY) != -1 || errno != ENOENT) {
        return 29;
    }
    const auto multi_result = userns_overlay_multi_checks();
    if (multi_result != 0) {
        return 40 + multi_result;
    }
    return 0;
}

int32_t userns_fs_child(int ready_fd, int go_fd) {
    constexpr char MINIOS_LAB_FS_USERNS_FS_ACL_NAME[] = "system.posix_acl_access";
    constexpr char MINIOS_LAB_FS_USERNS_FS_CAP_NAME[] = "security.capability";
    constexpr uint16_t MINIOS_LAB_FS_USERNS_FS_ACL_USER_OBJ = 0x01;
    constexpr uint16_t MINIOS_LAB_FS_USERNS_FS_ACL_USER = 0x02;
    constexpr uint16_t MINIOS_LAB_FS_USERNS_FS_ACL_GROUP_OBJ = 0x04;
    constexpr uint16_t MINIOS_LAB_FS_USERNS_FS_ACL_MASK = 0x10;
    constexpr uint16_t MINIOS_LAB_FS_USERNS_FS_ACL_OTHER = 0x20;
    constexpr uint32_t MINIOS_LAB_FS_USERNS_FS_ACL_SPECIAL = 0xFFFFFFFFU;
    constexpr uint32_t MINIOS_LAB_FS_USERNS_FS_ROOT_GID = 0;
    if (syscall(SYS_unshare, MINIOS_LAB_FS_USERNS_NEWUSER_FLAG | MINIOS_LAB_FS_USERNS_NEWNS_FLAG) != 0) {
        return 1;
    }
    if (!pipe_write_byte(ready_fd)) {
        return 2;
    }
    if (!pipe_read_byte(go_fd)) {
        return 3;
    }
    if (setresgid(MINIOS_LAB_FS_USERNS_FS_ROOT_GID, MINIOS_LAB_FS_USERNS_FS_ROOT_GID,
                  MINIOS_LAB_FS_USERNS_FS_ROOT_GID) != 0) {
        return 4;
    }
    if (setresuid(0, 0, 0) != 0) {
        return 5;
    }
    if (getuid() != 0 || getgid() != 0) {
        return 6;
    }
    if (syscall(SYS_mount, "none", MINIOS_LAB_FS_USERNS_FS_DIR, "tmpfs", 0, "") != 0) {
        return 7;
    }
    auto fd = open(MINIOS_LAB_FS_USERNS_FS_SECRET, O_CREAT | O_RDWR | O_TRUNC, 0600);
    if (fd < 0 || !write_text(fd, MINIOS_LAB_FS_USERNS_FS_SECRET_TEXT)) {
        if (fd >= 0) {
            close(fd);
        }
        return 8;
    }
    close(fd);
    if (!copy_file_with_mode("/musl", MINIOS_LAB_FS_USERNS_FS_EXEC, 0755)) {
        return 9;
    }
    fd = open(MINIOS_LAB_FS_USERNS_FS_ACL, O_CREAT | O_RDWR | O_TRUNC, 0600);
    if (fd < 0) {
        return 10;
    }
    close(fd);
    const LabAclEntry acl[] = {{MINIOS_LAB_FS_USERNS_FS_ACL_USER_OBJ, 6, MINIOS_LAB_FS_USERNS_FS_ACL_SPECIAL},
                               {MINIOS_LAB_FS_USERNS_FS_ACL_USER, 4, 2},
                               {MINIOS_LAB_FS_USERNS_FS_ACL_GROUP_OBJ, 0, MINIOS_LAB_FS_USERNS_FS_ACL_SPECIAL},
                               {MINIOS_LAB_FS_USERNS_FS_ACL_MASK, 4, MINIOS_LAB_FS_USERNS_FS_ACL_SPECIAL},
                               {MINIOS_LAB_FS_USERNS_FS_ACL_OTHER, 0, MINIOS_LAB_FS_USERNS_FS_ACL_SPECIAL}};
    uint8_t acl_buffer[128]{};
    size_t acl_length = 0;
    encode_acl(acl, sizeof(acl) / sizeof(acl[0]), acl_buffer, acl_length);
    if (setxattr(MINIOS_LAB_FS_USERNS_FS_ACL, MINIOS_LAB_FS_USERNS_FS_ACL_NAME, acl_buffer, acl_length, 0) != 0) {
        return 11;
    }
    uint8_t acl_read[128]{};
    if (getxattr(MINIOS_LAB_FS_USERNS_FS_ACL, MINIOS_LAB_FS_USERNS_FS_ACL_NAME, acl_read, sizeof(acl_read)) !=
            static_cast<ssize_t>(acl_length) ||
        memcmp(acl_read, acl_buffer, acl_length) != 0) {
        return 12;
    }
    const LabAclEntry unmapped_acl[] = {{MINIOS_LAB_FS_USERNS_FS_ACL_USER_OBJ, 6, MINIOS_LAB_FS_USERNS_FS_ACL_SPECIAL},
                                        {MINIOS_LAB_FS_USERNS_FS_ACL_USER, 4, 3},
                                        {MINIOS_LAB_FS_USERNS_FS_ACL_GROUP_OBJ, 0, MINIOS_LAB_FS_USERNS_FS_ACL_SPECIAL},
                                        {MINIOS_LAB_FS_USERNS_FS_ACL_MASK, 4, MINIOS_LAB_FS_USERNS_FS_ACL_SPECIAL},
                                        {MINIOS_LAB_FS_USERNS_FS_ACL_OTHER, 0, MINIOS_LAB_FS_USERNS_FS_ACL_SPECIAL}};
    encode_acl(unmapped_acl, sizeof(unmapped_acl) / sizeof(unmapped_acl[0]), acl_buffer, acl_length);
    if (setxattr(MINIOS_LAB_FS_USERNS_FS_ACL, MINIOS_LAB_FS_USERNS_FS_ACL_NAME, acl_buffer, acl_length, 0) != -1 ||
        errno != EINVAL) {
        return 13;
    }
    const auto acl_worker = fork();
    if (acl_worker < 0) {
        return 14;
    }
    if (!acl_worker) {
        if (setgroups(0, nullptr) != 0) {
            _exit(1);
        }
        if (setresgid(2, 2, 2) != 0) {
            _exit(2);
        }
        if (setresuid(2, 2, 2) != 0) {
            _exit(3);
        }
        const auto readable = open(MINIOS_LAB_FS_USERNS_FS_ACL, O_RDONLY);
        if (readable < 0) {
            _exit(4);
        }
        close(readable);
        const auto writable = open(MINIOS_LAB_FS_USERNS_FS_ACL, O_WRONLY);
        if (writable >= 0) {
            close(writable);
            _exit(5);
        }
        _exit(errno == EACCES ? 0 : 6);
    }
    int32_t status = 0;
    if (waitpid(acl_worker, &status, 0) != acl_worker) {
        return 15;
    }
    if (!WIFEXITED(status) || WEXITSTATUS(status) != 0) {
        return 15;
    }
    LabFileCapData capability{};
    capability.magic_etc = MINIOS_LAB_FS_CAP_V2_EFFECTIVE_MAGIC;
    capability.permitted_low = MINIOS_LAB_FS_CAP_DAC_OVERRIDE;
    if (setxattr(MINIOS_LAB_FS_USERNS_FS_EXEC, MINIOS_LAB_FS_USERNS_FS_CAP_NAME, &capability, 20, 0) != 0) {
        return 16;
    }
    uint8_t capability_read[32]{};
    const auto capability_length = getxattr(MINIOS_LAB_FS_USERNS_FS_EXEC, MINIOS_LAB_FS_USERNS_FS_CAP_NAME,
                                            capability_read, sizeof(capability_read));
    if (capability_length != 20) {
        return 17;
    }
    uint32_t capability_magic = 0;
    uint32_t capability_permitted = 0;
    memcpy(&capability_magic, capability_read, sizeof(capability_magic));
    memcpy(&capability_permitted, capability_read + 4, sizeof(capability_permitted));
    if (capability_magic != MINIOS_LAB_FS_CAP_V2_EFFECTIVE_MAGIC ||
        (capability_permitted & MINIOS_LAB_FS_CAP_DAC_OVERRIDE) == 0) {
        return 18;
    }
    const auto exec_result = run_userns_fs_exec(MINIOS_LAB_FS_USERNS_FS_EXEC, 2, "userns-cap");
    if (exec_result != 0) {
        return 100 + exec_result;
    }
    capability.magic_etc = MINIOS_LAB_FS_CAP_EFFECTIVE_MAGIC;
    capability.root_id = 2;
    if (setxattr(MINIOS_LAB_FS_USERNS_FS_EXEC, MINIOS_LAB_FS_USERNS_FS_CAP_NAME, &capability, sizeof(capability), 0) !=
        0) {
        return 19;
    }
    memset(capability_read, 0, sizeof(capability_read));
    const auto v3_length = getxattr(MINIOS_LAB_FS_USERNS_FS_EXEC, MINIOS_LAB_FS_USERNS_FS_CAP_NAME, capability_read,
                                    sizeof(capability_read));
    if (v3_length != 24) {
        return 20;
    }
    uint32_t root_id = 0;
    memcpy(&root_id, capability_read + 20, sizeof(root_id));
    if (root_id != 2) {
        return 21;
    }
    const auto no_cap_result = run_userns_fs_exec(MINIOS_LAB_FS_USERNS_FS_EXEC, 2, "userns-nocap");
    if (no_cap_result != 0) {
        return 120 + no_cap_result;
    }
    const auto overlay_result = userns_overlay_checks();
    if (overlay_result != 0) {
        return 200 + overlay_result;
    }
    return 0;
}

int32_t run_userns_fs_semantics() {
    (void)mkdir(MINIOS_LAB_FS_USERNS_FS_DIR, 0755);
    int ready[2]{};
    int go[2]{};
    if (pipe(ready) != 0 || pipe(go) != 0) {
        return 1;
    }
    const auto child = fork();
    if (child < 0) {
        return 2;
    }
    if (!child) {
        close(ready[0]);
        close(go[1]);
        _exit(userns_fs_child(ready[1], go[0]));
    }
    close(ready[1]);
    close(go[0]);
    int32_t result = 0;
    if (!pipe_read_byte(ready[0])) {
        result = 3;
    }
    if (!result) {
        char uid_path[64]{};
        char gid_path[64]{};
        if (!format_pid_subpath(uid_path, sizeof(uid_path), static_cast<uint32_t>(child), "/uid_map")) {
            result = 4;
        } else if (!format_pid_subpath(gid_path, sizeof(gid_path), static_cast<uint32_t>(child), "/gid_map")) {
            result = 4;
        } else if (!write_text_to_path(uid_path, "0 1000 1\n2 1001 1\n")) {
            result = 5;
        } else if (!write_text_to_path(gid_path, "0 1000 1\n2 1001 1\n")) {
            result = 6;
        }
    }
    (void)pipe_write_byte(go[1]);
    close(ready[0]);
    close(go[1]);
    int32_t status = 0;
    if (waitpid(child, &status, 0) != child) {
        result = result ? result : 7;
    } else if (!WIFEXITED(status) || WEXITSTATUS(status) != 0) {
        result = result ? result : (WIFEXITED(status) ? 100 + WEXITSTATUS(status) : 8);
    }
    (void)rmdir(MINIOS_LAB_FS_USERNS_FS_DIR);
    return result;
}

int32_t userns() {
    unlink(MINIOS_LAB_FS_USERNS_OWNED_PATH);
    unlink(MINIOS_LAB_FS_USERNS_OTHER_PATH);
    unlink(MINIOS_LAB_FS_USERNS_UNMAPPED_PATH);
    unlink(MINIOS_LAB_FS_USERNS_CREATED_PATH);
    unlink(MINIOS_LAB_FS_USERNS_CLONED_PATH);
    unlink(MINIOS_LAB_FS_USERNS_SETNS_PATH);
    auto fd = open(MINIOS_LAB_FS_USERNS_OWNED_PATH, O_CREAT | O_RDWR | O_TRUNC, 0640);
    if (fd < 0) {
        return 1;
    }
    if (!write_text(fd, "owned")) {
        close(fd);
        return 2;
    }
    close(fd);
    if (chown(MINIOS_LAB_FS_USERNS_OWNED_PATH, 0, 0) != 0) {
        return 3;
    }
    if (chmod(MINIOS_LAB_FS_USERNS_OWNED_PATH, 0640) != 0) {
        return 4;
    }
    fd = open(MINIOS_LAB_FS_USERNS_OTHER_PATH, O_CREAT | O_RDWR | O_TRUNC, 0600);
    if (fd < 0) {
        return 5;
    }
    close(fd);
    if (chown(MINIOS_LAB_FS_USERNS_OTHER_PATH, 1, 1) != 0) {
        return 6;
    }
    if (chmod(MINIOS_LAB_FS_USERNS_OTHER_PATH, 0000) != 0) {
        return 7;
    }
    fd = open(MINIOS_LAB_FS_USERNS_UNMAPPED_PATH, O_CREAT | O_RDWR | O_TRUNC, 0600);
    if (fd < 0) {
        return 10;
    }
    close(fd);
    if (chown(MINIOS_LAB_FS_USERNS_UNMAPPED_PATH, 2, 2) != 0) {
        return 11;
    }
    if (chmod(MINIOS_LAB_FS_USERNS_UNMAPPED_PATH, 0000) != 0) {
        return 12;
    }
    int ready[2]{};
    int go[2]{};
    if (pipe(ready) != 0 || pipe(go) != 0) {
        return 8;
    }
    const auto child = fork();
    if (child < 0) {
        return 9;
    }
    if (!child) {
        close(ready[0]);
        close(go[1]);
        _exit(userns_mapped_child(ready[1], go[0]));
    }
    close(ready[1]);
    close(go[0]);
    int32_t result = 0;
    if (!pipe_read_byte(ready[0])) {
        result = 20;
    }
    if (!result) {
        char uid_path[64]{};
        char gid_path[64]{};
        if (!format_pid_subpath(uid_path, sizeof(uid_path), static_cast<uint32_t>(child), "/uid_map")) {
            result = 21;
        } else if (!format_pid_subpath(gid_path, sizeof(gid_path), static_cast<uint32_t>(child), "/gid_map")) {
            result = 21;
        } else if (!write_text_to_path(uid_path, "1000 0 1\n2000 1 1\n")) {
            result = 22;
        } else if (!write_text_to_path_errno(uid_path, "0 0 1\n", EPERM)) {
            result = 23;
        } else if (!write_text_to_path(gid_path, "1000 0 1\n2000 1 1\n")) {
            result = 24;
        } else if (!write_text_to_path_errno(gid_path, "0 0 1\n", EPERM)) {
            result = 25;
        }
    }
    if (!result) {
        if (!pipe_write_byte(go[1])) {
            result = 26;
        }
    }
    close(ready[0]);
    close(go[1]);
    int32_t status = 0;
    if (waitpid(child, &status, 0) != child) {
        return 27;
    }
    if (!result) {
        if (!WIFEXITED(status)) {
            result = 28;
        } else if (WEXITSTATUS(status) != 0) {
            result = 100 + WEXITSTATUS(status);
        }
    }
    if (!result) {
        struct stat info{};
        if (stat(MINIOS_LAB_FS_USERNS_CREATED_PATH, &info) != 0) {
            result = 29;
        } else if (info.st_uid != 1 || info.st_gid != 0) {
            result = 30;
        }
    }
    const auto self_child = fork();
    if (self_child < 0) {
        result = result ? result : 31;
    } else if (!self_child) {
        _exit(userns_self_child());
    } else {
        int32_t self_status = 0;
        if (waitpid(self_child, &self_status, 0) != self_child) {
            result = result ? result : 32;
        } else if (!WIFEXITED(self_status)) {
            result = result ? result : 33;
        } else if (WEXITSTATUS(self_status) != 0) {
            result = result ? result : 200 + WEXITSTATUS(self_status);
        }
    }
    if (!result) {
        int clone_ready[2]{};
        int clone_go[2]{};
        if (pipe(clone_ready) != 0 || pipe(clone_go) != 0) {
            result = 34;
        } else {
            const auto cloned =
                syscall(SYS_clone, MINIOS_LAB_FS_USERNS_NEWUSER_FLAG | MINIOS_LAB_FS_USERNS_SIGCHLD_FLAG, 0, 0, 0, 0);
            if (cloned < 0) {
                close(clone_ready[0]);
                close(clone_ready[1]);
                close(clone_go[0]);
                close(clone_go[1]);
                result = 35;
            } else if (!cloned) {
                close(clone_ready[0]);
                close(clone_go[1]);
                _exit(userns_cloned_child(clone_ready[1], clone_go[0]));
            } else {
                close(clone_ready[1]);
                close(clone_go[0]);
                if (!pipe_read_byte(clone_ready[0])) {
                    result = 36;
                }
                if (!result) {
                    char uid_path[64]{};
                    char gid_path[64]{};
                    if (!format_pid_subpath(uid_path, sizeof(uid_path), static_cast<uint32_t>(cloned), "/uid_map")) {
                        result = 37;
                    } else if (!format_pid_subpath(gid_path, sizeof(gid_path), static_cast<uint32_t>(cloned),
                                                   "/gid_map")) {
                        result = 37;
                    } else if (!write_text_to_path(uid_path, "3000 0 1\n")) {
                        result = 38;
                    } else if (!write_text_to_path(gid_path, "3000 0 1\n")) {
                        result = 39;
                    }
                }
                if (!result) {
                    if (!pipe_write_byte(clone_go[1])) {
                        result = 40;
                    }
                }
                close(clone_ready[0]);
                close(clone_go[1]);
                int32_t clone_status = 0;
                if (waitpid(static_cast<pid_t>(cloned), &clone_status, 0) != static_cast<pid_t>(cloned)) {
                    result = result ? result : 41;
                } else if (!WIFEXITED(clone_status) || WEXITSTATUS(clone_status) != 0) {
                    result = result ? result : 300 + (WIFEXITED(clone_status) ? WEXITSTATUS(clone_status) : 100);
                }
                if (!result) {
                    struct stat info{};
                    if (stat(MINIOS_LAB_FS_USERNS_CLONED_PATH, &info) != 0) {
                        result = 42;
                    } else if (info.st_uid != 0 || info.st_gid != 0) {
                        result = 43;
                    }
                }
            }
        }
    }
    if (!result) {
        const auto setns_result = run_userns_setns();
        if (setns_result) {
            result = 400 + setns_result;
        }
    }
    if (!result) {
        const auto mnt_ns_result = run_mount_namespace_setns();
        if (mnt_ns_result) {
            result = 800 + mnt_ns_result;
        }
    }
    if (!result) {
        const auto uts_ns_result = run_uts_namespace_setns();
        if (uts_ns_result) {
            result = 900 + uts_ns_result;
        }
    }
    if (!result) {
        const auto ipc_ns_result = run_ipc_namespace_setns();
        if (ipc_ns_result) {
            result = 1000 + ipc_ns_result;
        }
    }
    if (!result) {
        const auto net_ns_result = run_net_namespace_setns();
        if (net_ns_result) {
            result = 1400 + net_ns_result;
        }
    }
    if (!result) {
        const auto timer_result = run_timer_checks();
        if (timer_result) {
            result = 2300 + timer_result;
        }
    }
    if (!result) {
        const auto time_ns_result = run_time_namespace_setns();
        if (time_ns_result) {
            result = 1500 + time_ns_result;
        }
    }
    if (!result) {
        const auto clone3_time_result = run_clone3_time_namespace();
        if (clone3_time_result) {
            result = 1900 + clone3_time_result;
        }
    }
    if (!result) {
        const auto cgroup_mount_result = run_cgroup_mount_view();
        if (cgroup_mount_result) {
            result = 1950 + cgroup_mount_result;
        }
    }
    if (!result) {
        const auto cgroup_ns_result = run_cgroup_namespace_setns();
        if (cgroup_ns_result) {
            result = 1600 + cgroup_ns_result;
        }
    }
    if (!result) {
        const auto nested_pid_result = run_nested_pid_namespace();
        if (nested_pid_result) {
            result = 1100 + nested_pid_result;
        }
    }
    if (!result) {
        const auto cleanup_result = run_pid1_cleanup();
        if (cleanup_result) {
            result = 1300 + cleanup_result;
        }
    }
    if (!result) {
        const auto pid_ns_result = run_pid_namespace_setns();
        if (pid_ns_result) {
            result = 600 + pid_ns_result;
        }
    }
    if (!result) {
        const auto combined_clone_result = run_userns_combined_clone();
        if (combined_clone_result) {
            result = 1700 + combined_clone_result;
        }
    }
    if (!result) {
        const auto combined_unshare_result = run_userns_combined_unshare();
        if (combined_unshare_result) {
            result = 1800 + combined_unshare_result;
        }
    }
    if (!result) {
        const auto fs_semantics_result = run_userns_fs_semantics();
        if (fs_semantics_result) {
            result = 2000 + fs_semantics_result;
        }
    }
    if (!result) {
        const auto advanced_result = run_overlay_advanced_features();
        if (advanced_result) {
            result = 2100 + advanced_result;
        }
    }
    unlink(MINIOS_LAB_FS_USERNS_OWNED_PATH);
    unlink(MINIOS_LAB_FS_USERNS_OTHER_PATH);
    unlink(MINIOS_LAB_FS_USERNS_UNMAPPED_PATH);
    unlink(MINIOS_LAB_FS_USERNS_CREATED_PATH);
    unlink(MINIOS_LAB_FS_USERNS_CLONED_PATH);
    unlink(MINIOS_LAB_FS_USERNS_SETNS_PATH);
    if (result) {
        return result;
    }
    return report("userns-ok\n");
}

}  // namespace

int32_t run(int32_t argc, char** argv) {
    if (argc == 2 && !strcmp(argv[1], "ptraceexec")) {
        return 0;
    }
    if (argc == 3 && !strcmp(argv[1], "sigstate")) {
        uint64_t write_fd = 0;
        if (!parse_u64_token(argv[2], strlen(argv[2]), write_fd)) {
            return 1;
        }
        struct sigaction caught{};
        struct sigaction ignored{};
        const auto first = sigaction(SIGUSR1, nullptr, &caught);
        const auto second = sigaction(SIGUSR2, nullptr, &ignored);
        const auto reset = first == 0 && caught.sa_handler == SIG_DFL;
        const auto keep_ignore = second == 0 && ignored.sa_handler == SIG_IGN;
        const char result = reset && keep_ignore ? 'S' : 'F';
        if (write(static_cast<int>(write_fd), &result, 1) != 1) {
            return 2;
        }
        return reset && keep_ignore ? 0 : 3;
    }
    if (argc == 2 && !strcmp(argv[1], "vforkexecchild")) {
        for (;;) {
            pause();
        }
    }
    if (argc >= 2 && !strcmp(argv[1], "corehelper")) {
        return corehelper(argc, argv);
    }
    if (argc == 4 && !strcmp(argv[1], "cgroup-peak-helper")) {
        uint64_t command_fd = 0;
        uint64_t ack_fd = 0;
        if (!parse_u64_token(argv[2], strlen(argv[2]), command_fd) ||
            !parse_u64_token(argv[3], strlen(argv[3]), ack_fd)) {
            return 1;
        }
        return cgroup_memory_peak_helper_process(static_cast<int>(command_fd), static_cast<int>(ack_fd));
    }
    if (argc >= 2 && !strcmp(argv[1], "procmarker")) {
        return procmarker();
    }
    if (argc >= 2 && !strcmp(argv[1], "filecapschild")) {
        return filecaps_child(argc, argv);
    }
    if (argc >= 2 && !strcmp(argv[1], "credchild")) {
        return credential_child(argc, argv);
    }
    if (argc != 2) {
        return -1;
    }
    if (!strcmp(argv[1], "paths")) {
        return paths();
    }
    if (!strcmp(argv[1], "symlinks")) {
        return symlinks();
    }
    if (!strcmp(argv[1], "permissions")) {
        return permissions();
    }
    if (!strcmp(argv[1], "timestamps")) {
        return timestamps();
    }
    if (!strcmp(argv[1], "capabilities")) {
        return capabilities();
    }
    if (!strcmp(argv[1], "xattr")) {
        return xattr();
    }
    if (!strcmp(argv[1], "filecaps")) {
        return filecaps();
    }
    if (!strcmp(argv[1], "procinfo")) {
        return procinfo();
    }
    if (!strcmp(argv[1], "securebits")) {
        return securebits();
    }
    if (!strcmp(argv[1], "userns")) {
        return userns();
    }
    return -1;
}
}  // namespace fs_tests
