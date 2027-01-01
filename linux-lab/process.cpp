#include <errno.h>
#include <fcntl.h>
#include <pthread.h>
#include <sched.h>
#include <signal.h>
#include <stdint.h>
#include <string.h>
#include <ucontext.h>
#include <unistd.h>

#include <sys/epoll.h>
#include <sys/prctl.h>
#include <sys/syscall.h>
#include <sys/wait.h>

#include <linux-lab/fs.hpp>
#include <linux-lab/process.hpp>

namespace process_tests {
namespace {
int32_t report(const char* line) {
    const auto size = strlen(line);
    const auto n = write(STDOUT_FILENO, line, size);
    return n == static_cast<ssize_t>(size) ? 0 : 99;
}

alignas(16) char g_alt_stack[16384];
volatile sig_atomic_t g_alternate = 0;
volatile sig_atomic_t g_count = 0;
volatile sig_atomic_t g_sender = 0;
volatile sig_atomic_t g_rt_count = 0;
volatile sig_atomic_t g_rt_signals[8]{};
volatile sig_atomic_t g_rt_values[8]{};
volatile sig_atomic_t g_rt_codes[8]{};
volatile sig_atomic_t g_rt_pids[8]{};
volatile sig_atomic_t g_rt_uids[8]{};
volatile sig_atomic_t g_restart_count = 0;
volatile sig_atomic_t g_ack_fd = -1;
void record(int32_t sig, siginfo_t* info, void* frame) {
    const auto* const context = static_cast<ucontext_t*>(frame);
    if (sig != SIGUSR1 || !context->uc_mcontext.__gregs[REG_PC]) {
        return;
    }
    const auto sp = reinterpret_cast<uintptr_t>(&context);
    const auto base = reinterpret_cast<uintptr_t>(g_alt_stack);
    if (sp >= base && sp - base < sizeof(g_alt_stack)) {
        g_alternate = 1;
    }
    g_sender = info->si_pid;
    g_count = g_count + 1;
}

void record_rt(int32_t sig, siginfo_t* info, void*) {
    const auto index = g_rt_count;
    if (index >= 8) {
        return;
    }
    g_rt_signals[index] = sig;
    g_rt_values[index] = info->si_value.sival_int;
    g_rt_codes[index] = info->si_code;
    g_rt_pids[index] = info->si_pid;
    g_rt_uids[index] = info->si_uid;
    g_rt_count = index + 1;
}

void count_signal(int32_t) {
    const auto saved = errno;
    g_restart_count = g_restart_count + 1;
    const auto fd = g_ack_fd;
    if (fd >= 0) {
        const char marker = 'a';
        (void)write(fd, &marker, 1);
    }
    errno = saved;
}

// After the gate byte, the parent's only blocking operation is the pipe
// read under test. Observe the sleep instead of guessing its start time.
bool wait_for_pipe_reader(pid_t parent) {
    constexpr size_t MINIOS_LAB_RESTART_PATH_BYTES = 48;
    constexpr size_t MINIOS_LAB_RESTART_STAT_BYTES = 128;
    constexpr size_t MINIOS_LAB_RESTART_PROBE_LIMIT = 4096;
    char path[MINIOS_LAB_RESTART_PATH_BYTES]{};
    if (!fs_tests::format_pid_subpath(path, sizeof(path), static_cast<uint32_t>(parent), "/stat")) {
        return false;
    }
    for (size_t attempt = 0; attempt < MINIOS_LAB_RESTART_PROBE_LIMIT; ++attempt) {
        const auto fd = open(path, O_RDONLY);
        if (fd < 0) {
            return false;
        }
        char text[MINIOS_LAB_RESTART_STAT_BYTES]{};
        const auto count = read(fd, text, sizeof(text) - 1);
        close(fd);
        if (count <= 0) {
            return false;
        }
        const auto* const end = strrchr(text, ')');
        if (end && strncmp(end, ") S ", sizeof(") S ") - 1) == 0) {
            return true;
        }
        sched_yield();
    }
    return false;
}

bool interrupt_pipe_reader(pid_t parent, int32_t commands, int32_t data, bool restart) {
    constexpr int32_t MINIOS_LAB_RESTART_ACK_TIMEOUT_MS = 2000;
    char token = 0;
    if (read(commands, &token, 1) != 1 || token != 'g') {
        return false;
    }
    const auto ep = epoll_create1(0);
    epoll_event event{};
    event.events = EPOLLIN;
    if (ep < 0 || epoll_ctl(ep, EPOLL_CTL_ADD, commands, &event)) {
        return false;
    }
    if (!wait_for_pipe_reader(parent) || kill(parent, SIGUSR2)) {
        return false;
    }
    // Keep the data writer open until the signal handler confirms delivery.
    // On timeout, exit closes it and releases a reader even if the signal was lost.
    if (epoll_wait(ep, &event, 1, MINIOS_LAB_RESTART_ACK_TIMEOUT_MS) != 1) {
        return false;
    }
    if (read(commands, &token, 1) != 1 || token != 'a') {
        return false;
    }
    return !restart || write(data, "R", 1) == 1;
}

bool check_interrupted_read(bool restart) {
    constexpr size_t MINIOS_LAB_RESTART_PIPE_ENDS = 2;
    struct sigaction action{};
    action.sa_handler = count_signal;
    action.sa_flags = restart ? SA_RESTART : 0;
    sigemptyset(&action.sa_mask);
    if (sigaction(SIGUSR2, &action, nullptr) != 0) {
        return false;
    }
    g_restart_count = 0;
    int32_t data[MINIOS_LAB_RESTART_PIPE_ENDS]{};
    int32_t commands[MINIOS_LAB_RESTART_PIPE_ENDS]{};
    if (pipe(data) != 0 || pipe(commands) != 0) {
        return false;
    }
    const auto parent = getpid();
    const auto child = fork();
    if (child < 0) {
        return false;
    }
    if (!child) {
        close(data[0]);
        close(commands[1]);
        _exit(interrupt_pipe_reader(parent, commands[0], data[1], restart) ? 0 : 1);
    }
    close(data[1]);
    close(commands[0]);
    g_ack_fd = commands[1];
    const auto started = write(commands[1], "g", 1) == 1;
    char byte = 0;
    const auto count = started ? read(data[0], &byte, 1) : 0;
    const auto saved_errno = errno;
    g_ack_fd = -1;
    close(commands[1]);
    close(data[0]);
    int32_t status = 0;
    if (waitpid(child, &status, 0) != child || !WIFEXITED(status)) {
        return false;
    }
    if (WEXITSTATUS(status) || g_restart_count != 1) {
        return false;
    }
    if (restart) {
        return count == 1 && byte == 'R';
    }
    return count == -1 && saved_errno == EINTR;
}

int32_t realtime() {
    const auto first_signal = static_cast<int32_t>(SIGRTMIN);
    const auto second_signal = static_cast<int32_t>(SIGRTMIN) + 1;
    struct sigaction action{};
    action.sa_sigaction = record_rt;
    action.sa_flags = SA_SIGINFO;
    sigemptyset(&action.sa_mask);
    if (sigaction(first_signal, &action, nullptr) != 0) {
        return 1;
    }
    if (sigaction(second_signal, &action, nullptr) != 0) {
        return 2;
    }
    sigset_t blocked{};
    sigemptyset(&blocked);
    sigaddset(&blocked, first_signal);
    if (sigprocmask(SIG_BLOCK, &blocked, nullptr) != 0) {
        return 3;
    }
    const auto self = getpid();
    const auto expected_uid = static_cast<int32_t>(getuid());
    for (int32_t value = 1; value <= 3; ++value) {
        union sigval payload{};
        payload.sival_int = value * 10;
        if (sigqueue(self, first_signal, payload) != 0) {
            return 4;
        }
    }
    sigset_t pending{};
    if (sigpending(&pending) != 0) {
        return 5;
    }
    if (!sigismember(&pending, first_signal)) {
        return 6;
    }
    if (sigprocmask(SIG_UNBLOCK, &blocked, nullptr) != 0) {
        return 7;
    }
    if (g_rt_count != 3) {
        return 8;
    }
    const int32_t expected_values[] = {10, 20, 30};
    for (int32_t i = 0; i < 3; ++i) {
        if (g_rt_values[i] != expected_values[i] || g_rt_signals[i] != first_signal) {
            return 9;
        }
        if (g_rt_codes[i] != SI_QUEUE || g_rt_pids[i] != self) {
            return 10;
        }
        if (g_rt_uids[i] != expected_uid) {
            return 11;
        }
    }
    siginfo_t direct{};
    direct.si_signo = first_signal;
    direct.si_code = SI_QUEUE;
    direct.si_pid = self;
    direct.si_uid = static_cast<uid_t>(expected_uid);
    direct.si_value.sival_int = 55;
    if (syscall(SYS_rt_tgsigqueueinfo, self, syscall(SYS_gettid), first_signal, &direct) != 0) {
        return 12;
    }
    if (g_rt_count != 4) {
        return 13;
    }
    if (g_rt_values[3] != 55 || g_rt_signals[3] != first_signal) {
        return 14;
    }
    if (g_rt_codes[3] != SI_QUEUE || g_rt_pids[3] != self) {
        return 15;
    }
    if (g_rt_uids[3] != expected_uid) {
        return 15;
    }
    sigset_t second_blocked{};
    sigemptyset(&second_blocked);
    sigaddset(&second_blocked, second_signal);
    if (sigprocmask(SIG_BLOCK, &second_blocked, nullptr) != 0) {
        return 16;
    }
    union sigval second_payload{};
    second_payload.sival_int = 40;
    if (sigqueue(self, second_signal, second_payload) != 0) {
        return 17;
    }
    if (sigprocmask(SIG_UNBLOCK, &second_blocked, nullptr) != 0) {
        return 18;
    }
    if (g_rt_count != 5) {
        return 19;
    }
    if (g_rt_values[4] != 40 || g_rt_signals[4] != second_signal) {
        return 20;
    }
    if (g_rt_codes[4] != SI_QUEUE || g_rt_pids[4] != self) {
        return 21;
    }
    if (g_rt_uids[4] != expected_uid) {
        return 21;
    }
    constexpr int32_t MINIOS_LAB_RESTART_READ_ERROR = 22;
    constexpr int32_t MINIOS_LAB_RESTART_INTERRUPT_ERROR = 23;
    if (!check_interrupted_read(true)) {
        return MINIOS_LAB_RESTART_READ_ERROR;
    }
    if (!check_interrupted_read(false)) {
        return MINIOS_LAB_RESTART_INTERRUPT_ERROR;
    }
    return report("realtime-ok\n");
}

int32_t signals() {
    struct sigaction action{};
    action.sa_sigaction = record;
    stack_t alternate{};
    alternate.ss_sp = g_alt_stack;
    alternate.ss_size = sizeof(g_alt_stack);
    const auto enabled = sigaltstack(&alternate, nullptr);
    if (enabled) {
        return 21;
    }
    action.sa_flags = SA_SIGINFO | SA_ONSTACK;
    const auto installed = sigaction(SIGUSR1, &action, nullptr);
    if (installed) {
        return 1;
    }
    sigset_t set{};
    sigemptyset(&set);
    sigaddset(&set, SIGUSR1);
    const auto blocked = sigprocmask(SIG_BLOCK, &set, nullptr);
    if (blocked) {
        return 2;
    }
    const auto self = getpid();
    for (size_t i = 0; i < 2; ++i) {
        const auto queued = kill(self, SIGUSR1);
        if (queued || g_count) {
            return 3;
        }
    }
    sigset_t pending{};
    const auto queried = sigpending(&pending);
    if (queried || !sigismember(&pending, SIGUSR1)) {
        return 4;
    }
    const auto unblocked = sigprocmask(SIG_UNBLOCK, &set, nullptr);
    if (unblocked || g_count != 1) {
        return 5;
    }
    if (g_sender != self) {
        return 6;
    }
    const auto sent = syscall(SYS_tgkill, self, syscall(SYS_gettid), SIGUSR1);
    if (sent || g_count != 2) {
        return 7;
    }
    if (!g_alternate) {
        return 22;
    }
    const auto masked = sigprocmask(SIG_BLOCK, &set, nullptr);
    if (masked) {
        return 23;
    }
    const auto queued = kill(self, SIGUSR1);
    if (queued) {
        return 24;
    }
    siginfo_t info{};
    const auto waited = sigwaitinfo(&set, &info);
    if (waited != SIGUSR1 || info.si_pid != self) {
        return 25;
    }
    const auto again = kill(self, SIGUSR1);
    if (again) {
        return 26;
    }
    sigset_t empty{};
    sigemptyset(&empty);
    const auto interrupted = sigsuspend(&empty);
    if (interrupted != -1 || errno != EINTR) {
        return 27;
    }
    // 信号在临时解除屏蔽之前已经处于 pending。超时只给错误实现留出退出途径。
    const auto ep = epoll_create1(EPOLL_CLOEXEC);
    const auto pending_again = kill(self, SIGUSR1);
    if (ep < 0 || pending_again) {
        return 29;
    }
    epoll_event event{};
    const auto result = epoll_pwait(ep, &event, 1, 100, &empty);
    if (result != -1 || errno != EINTR) {
        return 30;
    }
    close(ep);
    sigset_t previous{};
    const auto cleared = sigprocmask(SIG_UNBLOCK, &set, &previous);
    if (cleared || !sigismember(&previous, SIGUSR1)) {
        return 28;
    }
    action.sa_handler = SIG_IGN;
    action.sa_flags = 0;
    const auto ignored = sigaction(SIGUSR1, &action, nullptr);
    if (ignored) {
        return 8;
    }
    const auto dropped = kill(self, SIGUSR1);
    if (dropped || g_count != 4) {
        return 9;
    }
    const auto child = fork();
    if (child < 0) {
        return 10;
    }
    if (!child) {
        int32_t ends[2];
        const auto made = pipe(ends);
        if (made) {
            _exit(1);
        }
        close(ends[0]);
        const auto n = write(ends[1], "x", 1);
        _exit(n == 1 ? 2 : 3);
    }
    int32_t status = 0;
    const auto dead = waitpid(child, &status, 0);
    if (dead != child || !WIFSIGNALED(status)) {
        return 11;
    }
    if (WTERMSIG(status) != SIGPIPE) {
        return 12;
    }
    return report("signals-ok\n");
}

int32_t jobs() {
    int32_t gate[2];
    const auto made = pipe(gate);
    if (made) {
        return 1;
    }
    const auto child = fork();
    if (child < 0) {
        return 2;
    }
    if (!child) {
        close(gate[1]);
        char byte;
        const auto n = read(gate[0], &byte, 1);
        _exit(n == 1 ? 3 : 4);
    }
    close(gate[0]);
    const auto grouped = setpgid(child, child);
    if (grouped) {
        return 3;
    }
    const auto group = getpgid(child);
    if (group != child) {
        return 4;
    }
    const auto session = getsid(child);
    if (session != getsid(0)) {
        return 5;
    }
    const auto stop = kill(-group, SIGSTOP);
    if (stop) {
        return 6;
    }
    int32_t status = 0;
    const auto stopped = waitpid(-group, &status, WUNTRACED);
    if (stopped != child || !WIFSTOPPED(status)) {
        return 7;
    }
    if (WSTOPSIG(status) != SIGSTOP) {
        return 8;
    }
    const auto resumed = kill(-group, SIGCONT);
    if (resumed) {
        return 9;
    }
    const auto continued = waitpid(child, &status, WCONTINUED);
    if (continued != child || !WIFCONTINUED(status)) {
        return 10;
    }
    const auto killed = kill(-group, SIGTERM);
    if (killed) {
        return 11;
    }
    const auto waited = waitpid(child, &status, 0);
    close(gate[1]);
    if (waited != child || !WIFSIGNALED(status)) {
        return 12;
    }
    if (WTERMSIG(status) != SIGTERM) {
        return 13;
    }
    const auto second = fork();
    if (second < 0) {
        return 14;
    }
    if (!second) {
        const auto id = setsid();
        const auto sid = getsid(0);
        const auto pgid = getpgid(0);
        if (id != sid || id != pgid) {
            _exit(2);
        }
        _exit(id == getpid() ? 0 : 3);
    }
    const auto done = waitpid(second, &status, 0);
    if (done != second || status) {
        return 15;
    }
    return report("jobs-ok\n");
}

[[noreturn]] void stopped_job(int32_t output) {
    const auto grouped = setpgid(0, 0);
    if (grouped) {
        _exit(1);
    }
    sigset_t hangup{};
    sigemptyset(&hangup);
    sigaddset(&hangup, SIGHUP);
    const auto blocked = sigprocmask(SIG_BLOCK, &hangup, nullptr);
    if (blocked) {
        _exit(2);
    }
    const auto stopped = kill(0, SIGSTOP);
    if (stopped) {
        _exit(3);
    }
    // 父进程退出使已停止的作业组成为孤儿。恢复后应能取到同一次转移产生的挂断信号。
    siginfo_t info{};
    const auto signal = sigwaitinfo(&hangup, &info);
    if (signal != SIGHUP) {
        _exit(4);
    }
    const auto sent = write(output, "h", 1);
    _exit(sent == 1 ? 0 : 5);
}

bool orphaned_job() {
    int32_t ends[2];
    const auto created = pipe(ends);
    if (created) {
        return false;
    }
    const auto parent = fork();
    if (parent < 0) {
        return false;
    }
    if (!parent) {
        close(ends[0]);
        const auto session = setsid();
        if (session < 0) {
            _exit(1);
        }
        const auto job = fork();
        if (job < 0) {
            _exit(2);
        }
        if (!job) {
            stopped_job(ends[1]);
        }
        int32_t state = 0;
        const auto pid = waitpid(job, &state, WUNTRACED);
        if (pid != job || !WIFSTOPPED(state)) {
            _exit(3);
        }
        _exit(0);
    }
    close(ends[1]);
    int32_t status = 0;
    const auto collected = waitpid(parent, &status, 0);
    if (collected != parent || status) {
        return false;
    }
    char marker = 0;
    const auto n = read(ends[0], &marker, 1);
    if (n != 1 || marker != 'h') {
        return false;
    }
    const auto eof = read(ends[0], &marker, 1);
    close(ends[0]);
    return eof == 0;
}

int32_t subreaper_case() {
    int32_t value = -1;
    if (prctl(PR_GET_CHILD_SUBREAPER, &value, 0, 0, 0) != 0 || value != 0) {
        return 1;
    }
    if (prctl(PR_SET_CHILD_SUBREAPER, 1, 0, 0, 0) != 0) {
        return 2;
    }
    value = -1;
    if (prctl(PR_GET_CHILD_SUBREAPER, &value, 0, 0, 0) != 0 || value != 1) {
        return 3;
    }
    if (prctl(PR_SET_CHILD_SUBREAPER, 2, 0, 0, 0) != 0) {
        return 4;
    }
    value = 0;
    if (prctl(PR_GET_CHILD_SUBREAPER, &value, 0, 0, 0) != 0 || value != 1) {
        return 5;
    }
    if (prctl(PR_GET_CHILD_SUBREAPER, reinterpret_cast<int32_t*>(0), 0, 0, 0) != -1 || errno != EFAULT) {
        return 6;
    }
    if (prctl(PR_SET_CHILD_SUBREAPER, 1, 0, 0, 0) != 0) {
        return 7;
    }
    int32_t gate[2]{};
    if (pipe(gate) != 0) {
        return 8;
    }
    const auto parent_pid = getpid();
    const auto middle = fork();
    if (middle < 0) {
        close(gate[0]);
        close(gate[1]);
        return 9;
    }
    if (!middle) {
        int32_t inherited = -1;
        if (prctl(PR_GET_CHILD_SUBREAPER, &inherited, 0, 0, 0) != 0 || inherited != 0) {
            _exit(21);
        }
        const auto grandchild = fork();
        if (grandchild < 0) {
            _exit(22);
        }
        if (!grandchild) {
            const char ready = 'x';
            if (write(gate[1], &ready, 1) != 1) {
                _exit(23);
            }
            while (getppid() != parent_pid) {
                sched_yield();
            }
            _exit(42);
        }
        close(gate[1]);
        char byte = 0;
        if (read(gate[0], &byte, 1) != 1 || byte != 'x') {
            _exit(24);
        }
        _exit(0);
    }
    close(gate[0]);
    close(gate[1]);
    int32_t status = 0;
    if (waitpid(middle, &status, 0) != middle) {
        return 10;
    }
    if (!WIFEXITED(status) || WEXITSTATUS(status) != 0) {
        return 11;
    }
    const auto adopted = waitpid(-1, &status, 0);
    if (adopted <= 0) {
        return 12;
    }
    if (!WIFEXITED(status) || WEXITSTATUS(status) != 42) {
        return 13;
    }
    if (prctl(PR_SET_CHILD_SUBREAPER, 0, 0, 0, 0) != 0) {
        return 14;
    }
    value = -1;
    if (prctl(PR_GET_CHILD_SUBREAPER, &value, 0, 0, 0) != 0 || value != 0) {
        return 15;
    }
    return 0;
}

int32_t orphan() {
    const auto continued = orphaned_job();
    if (!continued) {
        return 9;
    }
    int32_t gate[2];
    const auto made = pipe(gate);
    if (made) {
        return 1;
    }
    const auto parent = fork();
    if (parent < 0) {
        return 2;
    }
    if (!parent) {
        close(gate[0]);
        const auto child = fork();
        if (child < 0) {
            _exit(1);
        }
        if (child) {
            _exit(0);
        }
        while (getppid() != 1) {
            sched_yield();
        }
        const auto sent = write(gate[1], "x", 1);
        _exit(sent == 1 ? 0 : 2);
    }
    close(gate[1]);
    int32_t status = 0;
    const auto collected = waitpid(parent, &status, 0);
    if (collected != parent || status) {
        return 3;
    }
    char byte = 0;
    const auto size = read(gate[0], &byte, 1);
    if (size != 1 || byte != 'x') {
        return 4;
    }
    const auto eof = read(gate[0], &byte, 1);
    close(gate[0]);
    if (eof) {
        return 5;
    }
    const auto subreaper = subreaper_case();
    if (subreaper) {
        return 10 + subreaper;
    }
    struct sigaction ignore{};
    ignore.sa_handler = SIG_IGN;
    const auto installed = sigaction(SIGCHLD, &ignore, nullptr);
    if (installed) {
        return 6;
    }
    const auto automatic = fork();
    if (automatic < 0) {
        return 7;
    }
    if (!automatic) {
        _exit(42);
    }
    const auto result = waitpid(automatic, &status, 0);
    if (result != -1 || errno != ECHILD) {
        return 8;
    }
    return report("orphan-ok\n");
}

struct Group {
    int32_t gate[2];
    bool worker;
    pid_t leader;
};

[[noreturn]] void replace(pid_t leader) {
    char path[] = "/musl";
    char arg[] = "replaced";
    char digits[16]{};
    // 从后往前写十进制，最后一个字节保留初始化时的字符串终止符。
    size_t i = sizeof(digits) - 1;
    while (leader) {
        --i;
        digits[i] = static_cast<char>('0' + leader % 10);
        leader /= 10;
    }
    char* args[] = {path, arg, digits + i, nullptr};
    char* env[] = {nullptr};
    execve(path, args, env);
    _exit(50);
}

void* partner(void* arg) {
    const auto& group = *static_cast<Group*>(arg);
    char byte;
    const auto n = read(group.gate[0], &byte, 1);
    if (group.worker && n == 1) {
        replace(group.leader);
    }
    _exit(n == 1 ? 51 : 52);
}

void* fork_worker(void*) {
    const auto child = syscall(SYS_clone, SIGCHLD, 0, 0, 0, 0);
    if (child < 0) {
        return reinterpret_cast<void*>(1);
    }
    if (!child) {
        _exit(37);
    }
    int32_t status = 0;
    const auto reaped = waitpid(child, &status, 0);
    if (reaped != child || !WIFEXITED(status)) {
        return reinterpret_cast<void*>(2);
    }
    if (WEXITSTATUS(status) != 37) {
        return reinterpret_cast<void*>(3);
    }
    return nullptr;
}
constexpr size_t MINIOS_LAB_SPREAD_WORKERS_COUNT = 16;
constexpr size_t MINIOS_LAB_SPREAD_YIELDS_COUNT = 256;
int32_t spread_worker(int32_t gate) {
    char token = 0;
    const auto read_count = read(gate, &token, 1);
    if (read_count != 1) {
        return 1;
    }
    for (size_t i = 0; i < MINIOS_LAB_SPREAD_YIELDS_COUNT; ++i) {
        const auto rc = sched_yield();
        if (rc) {
            return 2;
        }
    }
    return 0;
}

int32_t recycle() {
    constexpr int32_t MINIOS_LAB_RECYCLE_TEST_ROUNDS = 32;
    for (int32_t round = 0; round < MINIOS_LAB_RECYCLE_TEST_ROUNDS; ++round) {
        const auto child = fork();
        if (child < 0) {
            return 1;
        }
        if (!child) {
            const auto devnull = open("/dev/null", O_RDWR);
            if (devnull >= 0) {
                dup2(devnull, STDOUT_FILENO);
                dup2(devnull, STDERR_FILENO);
                if (devnull > STDERR_FILENO) {
                    close(devnull);
                }
            }
            char path[] = "/bin/cat";
            char input[] = "/tmp/abi/input";
            char* args[] = {path, input, nullptr};
            char* env[] = {nullptr};
            execve(path, args, env);
            _exit(127);
        }
        int32_t status = 0;
        if (waitpid(child, &status, 0) != child) {
            return 2;
        }
        if (!WIFEXITED(status) || WEXITSTATUS(status) != 0) {
            return 3;
        }
    }
    return report("recycle-ok\n");
}

int32_t spread() {
    int32_t gate[2];
    const auto created = pipe(gate);
    if (created) {
        return 1;
    }
    pid_t children[MINIOS_LAB_SPREAD_WORKERS_COUNT];
    for (auto& pid : children) {
        pid = fork();
        if (pid < 0) {
            return 2;
        }
        if (!pid) {
            close(gate[1]);
            _exit(spread_worker(gate[0]));
        }
    }
    close(gate[0]);
    char tokens[MINIOS_LAB_SPREAD_WORKERS_COUNT]{};
    const auto sent = write(gate[1], tokens, sizeof(tokens));
    close(gate[1]);
    if (sent != sizeof(tokens)) {
        return 3;
    }
    for (const auto pid : children) {
        int32_t status = 0;
        const auto reaped = waitpid(pid, &status, 0);
        if (reaped != pid || status) {
            return 4;
        }
    }
    return report("spread-ok\n");
}

int32_t dynamic() {
    int32_t status = 0;
    const auto first = fork();
    if (first < 0) {
        return 1;
    }
    if (!first) {
        char path[] = "/dyn";
        char* args[] = {path, nullptr};
        char* env[] = {nullptr};
        execve(path, args, env);
        _exit(100);
    }
    if (waitpid(first, &status, 0) != first) {
        return 2;
    }
    if (!WIFEXITED(status) || WEXITSTATUS(status) != 0) {
        return 2;
    }
    const auto second = fork();
    if (second < 0) {
        return 3;
    }
    if (!second) {
        char path[] = "/dyn_missing";
        char* args[] = {path, nullptr};
        char* env[] = {nullptr};
        const auto result = execve(path, args, env);
        _exit(result == -1 && errno == ENOENT ? 0 : 1);
    }
    if (waitpid(second, &status, 0) != second) {
        return 4;
    }
    if (!WIFEXITED(status) || WEXITSTATUS(status) != 0) {
        return 4;
    }
    return report("dynamic-ok\n");
}

int32_t threadfork() {
    pthread_t thread{};
    const auto made = pthread_create(&thread, nullptr, fork_worker, nullptr);
    if (made) {
        return 1;
    }
    void* value = nullptr;
    const auto joined = pthread_join(thread, &value);
    if (joined || value) {
        return 2;
    }
    return report("threadfork-ok\n");
}
int32_t execute(bool worker) {
    Group group{{}, worker, getpid()};
    const auto made = pipe2(group.gate, O_CLOEXEC);
    if (made) {
        return 1;
    }
    pthread_t thread{};
    const auto created = pthread_create(&thread, nullptr, partner, &group);
    if (created) {
        return 2;
    }
    char path[] = "/unknown";
    char* args[] = {path, nullptr};
    char* env[] = {nullptr};
    const auto error = execve(path, args, env);
    if (error != -1 || errno != ENOENT) {
        return 3;
    }
    if (!worker) {
        replace(group.leader);
    }
    // 先验证失败的 exec 没有撤掉同伴。放行后主线程停在另一个等待点，避免读掉自己的令牌。
    const auto posted = write(group.gate[1], "x", 1);
    if (posted != 1) {
        return 4;
    }
    const auto joined = pthread_join(thread, nullptr);
    return joined ? 5 : 6;
}
}  // namespace

int32_t run(int32_t argc, char** argv) {
    if (!strcmp(argv[1], "spread")) {
        return spread();
    }
    if (!strcmp(argv[1], "recycle")) {
        return recycle();
    }
    if (!strcmp(argv[1], "threadfork")) {
        return threadfork();
    }
    if (!strcmp(argv[1], "dynamic")) {
        return dynamic();
    }
    if (!strcmp(argv[1], "signals")) {
        return signals();
    }
    if (!strcmp(argv[1], "realtime")) {
        return realtime();
    }
    if (!strcmp(argv[1], "jobs")) {
        return jobs();
    }
    if (!strcmp(argv[1], "orphan")) {
        return orphan();
    }
    if (!strcmp(argv[1], "execleader")) {
        return execute(false);
    }
    if (!strcmp(argv[1], "execworker")) {
        return execute(true);
    }
    if (argc == 3 && !strcmp(argv[1], "replaced")) {
        pid_t expected = 0;
        for (const auto* p = argv[2]; *p; ++p) {
            expected = expected * 10 + *p - '0';
        }
        const auto actual = getpid();
        if (actual != expected || actual != syscall(SYS_gettid)) {
            return 6;
        }
        const auto flags = fcntl(3, F_GETFD);
        if (flags != -1 || errno != EBADF) {
            return 7;
        }
        return report("exec-ok\n");
    }
    return -1;
}
}  // namespace process_tests
