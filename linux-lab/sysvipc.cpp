#include <errno.h>
#include <fcntl.h>
#include <sched.h>
#include <stdint.h>
#include <string.h>
#include <time.h>
#include <unistd.h>

#include <sys/ipc.h>
#include <sys/mman.h>
#include <sys/msg.h>
#include <sys/sem.h>
#include <sys/shm.h>
#include <sys/syscall.h>
#include <sys/wait.h>

#include <linux-lab/sysvipc.hpp>

namespace sysvipc_tests {
namespace {
constexpr int32_t MINIOS_LAB_SYSVIPC_SHM_BYTES = 5000;
constexpr int32_t MINIOS_LAB_SYSVIPC_SEM_VALUE = 5;
constexpr int32_t MINIOS_LAB_SYSVIPC_POLL_LIMIT = 200000;
constexpr uint32_t MINIOS_LAB_SYSVIPC_CLONE_NEWIPC_FLAG = 0x08000000UL;
constexpr key_t MINIOS_LAB_SYSVIPC_SEM_KEY = 0x51000001;
constexpr key_t MINIOS_LAB_SYSVIPC_SHM_KEY = 0x51000002;
constexpr key_t MINIOS_LAB_SYSVIPC_MISSING_KEY = 0x51000003;
constexpr key_t MINIOS_LAB_SYSVIPC_STATUS_MSG_KEY = 0x51000004;
constexpr key_t MINIOS_LAB_SYSVIPC_STATUS_SEM_KEY = 0x51000005;
constexpr key_t MINIOS_LAB_SYSVIPC_STATUS_SHM_KEY = 0x51000006;
constexpr unsigned long MINIOS_LAB_SYSVIPC_CLONE_SYSVSEM_FLAG = 0x00040000UL;
constexpr uint32_t MINIOS_LAB_SYSVIPC_CLONE3_ARGS_BYTES = 88;
constexpr int32_t MINIOS_LAB_SYSVIPC_CLONE_UNDO_BASE = 20;
constexpr int32_t MINIOS_LAB_SYSVIPC_STATUS_SCAN_LIMIT = 64;
constexpr int32_t MINIOS_LAB_SYSVIPC_STATUS_SHM_BYTES = 4096;
constexpr int32_t MINIOS_LAB_SYSVIPC_TIMEOUT_NANOSECONDS = 10000000;
constexpr uint8_t MINIOS_LAB_SYSVIPC_MARKER_BYTE = 0xA5;

int32_t report(const char* line) {
    const auto size = strlen(line);
    const auto written = write(STDOUT_FILENO, line, size);
    return written == static_cast<ssize_t>(size) ? 0 : 99;
}

bool is_error(long result, int expected) {
    return result == -1 && errno == expected;
}

bool wait_sem_count(int32_t semid, int32_t member, int32_t command, int32_t expected) {
    for (int32_t i = 0; i < MINIOS_LAB_SYSVIPC_POLL_LIMIT; ++i) {
        const auto count = semctl(semid, member, command);
        if (count == expected) {
            return true;
        }
        sched_yield();
    }
    return false;
}

int32_t shared_memory_child(int32_t shmid, int32_t inherited, uint8_t* inherited_address) {
    if (inherited_address[0] != MINIOS_LAB_SYSVIPC_MARKER_BYTE) {
        return 1;
    }
    if (inherited_address[MINIOS_LAB_SYSVIPC_SHM_BYTES - 1] != MINIOS_LAB_SYSVIPC_MARKER_BYTE) {
        return 2;
    }
    shmid_ds status{};
    if (shmctl(shmid, IPC_STAT, &status) != 0) {
        return 3;
    }
    if (status.shm_nattch != 2) {
        return 4;
    }
    void* const attached = shmat(shmid, nullptr, 0);
    if (attached == reinterpret_cast<void*>(-1)) {
        return 5;
    }
    if (shmctl(shmid, IPC_STAT, &status) != 0) {
        return 6;
    }
    if (status.shm_nattch != 3) {
        return 7;
    }
    auto* const bytes = static_cast<uint8_t*>(attached);
    bytes[1] = 0x3c;
    if (shmdt(attached) != 0) {
        return 8;
    }
    if (shmctl(shmid, IPC_STAT, &status) != 0) {
        return 9;
    }
    if (status.shm_nattch != 2) {
        return 10;
    }
    if (inherited) {
        inherited_address[0] = MINIOS_LAB_SYSVIPC_MARKER_BYTE;
    }
    return 0;
}

int32_t shared_memory() {
    const auto shmid = shmget(MINIOS_LAB_SYSVIPC_SHM_KEY, MINIOS_LAB_SYSVIPC_SHM_BYTES, IPC_CREAT | IPC_EXCL | 0600);
    if (shmid < 0) {
        return 1;
    }
    shmid_ds status{};
    if (shmctl(shmid, IPC_STAT, &status) != 0) {
        return 2;
    }
    if (status.shm_segsz != static_cast<size_t>(MINIOS_LAB_SYSVIPC_SHM_BYTES)) {
        return 3;
    }
    if (status.shm_nattch != 0) {
        return 4;
    }
    if ((status.shm_perm.mode & 0777) != 0600) {
        return 5;
    }
    if (status.shm_cpid != getpid()) {
        return 6;
    }
    if (shmget(MINIOS_LAB_SYSVIPC_SHM_KEY, MINIOS_LAB_SYSVIPC_SHM_BYTES, 0) != shmid) {
        return 7;
    }
    if (!is_error(shmget(MINIOS_LAB_SYSVIPC_SHM_KEY, MINIOS_LAB_SYSVIPC_SHM_BYTES, IPC_CREAT | IPC_EXCL | 0600),
                  EEXIST)) {
        return 8;
    }
    if (!is_error(shmget(IPC_PRIVATE, 0, IPC_CREAT | 0600), EINVAL)) {
        return 9;
    }
    void* const mapping = shmat(shmid, nullptr, 0);
    if (mapping == reinterpret_cast<void*>(-1)) {
        return 10;
    }
    auto* const bytes = static_cast<uint8_t*>(mapping);
    for (int32_t i = 0; i < MINIOS_LAB_SYSVIPC_SHM_BYTES; ++i) {
        bytes[i] = static_cast<uint8_t>((i * 37 + 11) & 0xff);
    }
    if (shmctl(shmid, IPC_STAT, &status) != 0) {
        return 11;
    }
    if (status.shm_nattch != 1) {
        return 12;
    }
    if (status.shm_lpid != getpid()) {
        return 13;
    }
    shmid_ds update = status;
    update.shm_perm.mode = 0640;
    if (shmctl(shmid, IPC_SET, &update) != 0) {
        return 14;
    }
    if (shmctl(shmid, IPC_STAT, &status) != 0) {
        return 15;
    }
    if ((status.shm_perm.mode & 0777) != 0640) {
        return 16;
    }
    if (!is_error(shmdt(bytes + 4096), EINVAL)) {
        return 17;
    }
    bytes[0] = MINIOS_LAB_SYSVIPC_MARKER_BYTE;
    bytes[MINIOS_LAB_SYSVIPC_SHM_BYTES - 1] = MINIOS_LAB_SYSVIPC_MARKER_BYTE;
    const auto child = fork();
    if (child < 0) {
        return 18;
    }
    if (!child) {
        _exit(shared_memory_child(shmid, 1, bytes));
    }
    int32_t child_status = 0;
    if (waitpid(child, &child_status, 0) != child) {
        return 19;
    }
    if (!WIFEXITED(child_status)) {
        return 20;
    }
    if (WEXITSTATUS(child_status) != 0) {
        return 100 + WEXITSTATUS(child_status);
    }
    if (bytes[0] != MINIOS_LAB_SYSVIPC_MARKER_BYTE) {
        return 21;
    }
    if (bytes[1] != 0x3c) {
        return 22;
    }
    if (shmctl(shmid, IPC_STAT, &status) != 0) {
        return 22;
    }
    if (status.shm_nattch != 1) {
        return 23;
    }
    void* const readonly = shmat(shmid, nullptr, SHM_RDONLY);
    if (readonly == reinterpret_cast<void*>(-1)) {
        return 24;
    }
    if (static_cast<uint8_t*>(readonly)[0] != MINIOS_LAB_SYSVIPC_MARKER_BYTE) {
        return 25;
    }
    if (shmdt(readonly) != 0) {
        return 26;
    }
    if (shmdt(bytes) != 0) {
        return 27;
    }
    if (!is_error(shmdt(bytes), EINVAL)) {
        return 28;
    }
    if (shmctl(shmid, IPC_STAT, &status) != 0) {
        return 29;
    }
    if (status.shm_nattch != 0) {
        return 30;
    }
    void* const detached_mapping = shmat(shmid, nullptr, 0);
    if (detached_mapping == reinterpret_cast<void*>(-1)) {
        return 31;
    }
    auto* const detached_bytes = static_cast<uint8_t*>(detached_mapping);
    if (shmctl(shmid, IPC_RMID, nullptr) != 0) {
        return 32;
    }
    if (shmctl(shmid, IPC_STAT, &status) != 0) {
        return 33;
    }
    if ((status.shm_perm.mode & SHM_DEST) == 0) {
        return 34;
    }
    if (status.shm_nattch != 1) {
        return 35;
    }
    const auto replacement =
        shmget(MINIOS_LAB_SYSVIPC_SHM_KEY, MINIOS_LAB_SYSVIPC_SHM_BYTES, IPC_CREAT | IPC_EXCL | 0600);
    if (replacement < 0) {
        return 36;
    }
    if (replacement == shmid) {
        return 37;
    }
    if (shmctl(replacement, IPC_RMID, nullptr) != 0) {
        return 38;
    }
    void* const second = shmat(shmid, nullptr, 0);
    if (second == reinterpret_cast<void*>(-1)) {
        return 39;
    }
    if (static_cast<uint8_t*>(second)[0] != MINIOS_LAB_SYSVIPC_MARKER_BYTE) {
        return 40;
    }
    if (shmdt(second) != 0) {
        return 41;
    }
    if (shmdt(detached_bytes) != 0) {
        return 42;
    }
    if (!is_error(shmctl(shmid, IPC_STAT, &status), EINVAL)) {
        return 43;
    }
    const auto missing = shmat(shmid, nullptr, 0);
    if (missing != reinterpret_cast<void*>(-1)) {
        return 44;
    }
    if (errno != EINVAL) {
        return 45;
    }
    if (!is_error(shmget(MINIOS_LAB_SYSVIPC_MISSING_KEY, 1, 0), ENOENT)) {
        return 46;
    }
    return 0;
}

bool set_sem_values(int32_t semid, uint16_t first, uint16_t second) {
    uint16_t values[2] = {first, second};
    return semctl(semid, 0, SETALL, values) == 0;
}

int32_t semaphore_waiter(int32_t semid, bool zero_wait) {
    sembuf operation{};
    operation.sem_num = 0;
    operation.sem_op = zero_wait ? 0 : static_cast<short>(-1);
    operation.sem_flg = 0;
    return semop(semid, &operation, 1) == 0 ? 0 : 1;
}

int32_t semaphore_undo_child(int32_t semid) {
    sembuf operation{};
    operation.sem_num = 0;
    operation.sem_op = -1;
    operation.sem_flg = SEM_UNDO;
    if (semop(semid, &operation, 1) != 0) {
        return 1;
    }
    return 0;
}
struct LabSysvipcClone3Args {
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
static_assert(sizeof(LabSysvipcClone3Args) == MINIOS_LAB_SYSVIPC_CLONE3_ARGS_BYTES);

bool adjust_sem_undo(int32_t semid, int16_t delta) {
    sembuf operation{};
    operation.sem_num = 0;
    operation.sem_op = delta;
    operation.sem_flg = SEM_UNDO;
    return semop(semid, &operation, 1) == 0;
}

int32_t semaphore_clone_shared_worker(int32_t semid) {
    if (!adjust_sem_undo(semid, -4)) {
        return 1;
    }
    const auto legacy =
        syscall(SYS_clone, static_cast<long>(SIGCHLD | MINIOS_LAB_SYSVIPC_CLONE_SYSVSEM_FLAG), 0, 0, 0, 0);
    if (legacy < 0) {
        return 2;
    }
    if (!legacy) {
        _exit(adjust_sem_undo(semid, -3) ? 0 : 10);
    }
    LabSysvipcClone3Args args{};
    args.flags = MINIOS_LAB_SYSVIPC_CLONE_SYSVSEM_FLAG;
    args.exit_signal = SIGCHLD;
    const auto shared = syscall(SYS_clone3, &args, sizeof(args));
    if (shared < 0) {
        return 3;
    }
    if (!shared) {
        _exit(adjust_sem_undo(semid, -2) ? 0 : 11);
    }
    int32_t status = 0;
    if (waitpid(static_cast<pid_t>(legacy), &status, 0) != static_cast<pid_t>(legacy)) {
        return 4;
    }
    if (!WIFEXITED(status) || WEXITSTATUS(status) != 0) {
        return 5;
    }
    status = 0;
    if (waitpid(static_cast<pid_t>(shared), &status, 0) != static_cast<pid_t>(shared)) {
        return 6;
    }
    if (!WIFEXITED(status) || WEXITSTATUS(status) != 0) {
        return 7;
    }
    if (semctl(semid, 0, GETVAL) != MINIOS_LAB_SYSVIPC_CLONE_UNDO_BASE - 9) {
        return 8;
    }
    return 0;
}

int32_t semaphore_fork_copy_worker(int32_t semid) {
    if (!adjust_sem_undo(semid, -2)) {
        return 1;
    }
    const auto child = fork();
    if (child < 0) {
        return 2;
    }
    if (!child) {
        _exit(0);
    }
    int32_t status = 0;
    if (waitpid(child, &status, 0) != child) {
        return 3;
    }
    if (!WIFEXITED(status) || WEXITSTATUS(status) != 0) {
        return 4;
    }
    if (semctl(semid, 0, GETVAL) != MINIOS_LAB_SYSVIPC_CLONE_UNDO_BASE - 2) {
        return 5;
    }
    if (unshare(MINIOS_LAB_SYSVIPC_CLONE_SYSVSEM_FLAG) != 0) {
        return 6;
    }
    if (semctl(semid, 0, GETVAL) != MINIOS_LAB_SYSVIPC_CLONE_UNDO_BASE) {
        return 7;
    }
    return 0;
}

bool wait_ipc_worker(pid_t child) {
    auto status = 0;
    if (child <= 0 || waitpid(child, &status, 0) != child) {
        return false;
    }
    return WIFEXITED(status) && !WEXITSTATUS(status);
}

bool reset_undo_worker(decltype(STDIN_FILENO) semid, bool reset_all) {
    constexpr auto MINIOS_LAB_SYSVIPC_UNDO_FLAGS = IPC_NOWAIT | SEM_UNDO;
    sembuf changes[] = {{0, -1, MINIOS_LAB_SYSVIPC_UNDO_FLAGS}, {1, -1, MINIOS_LAB_SYSVIPC_UNDO_FLAGS}};
    if (semop(semid, changes, sizeof(changes) / sizeof(changes[0]))) {
        return false;
    }
    // A distinct process must invalidate the still-live owner's adjustments.
    const auto setter = fork();
    if (!setter) {
        const auto ok = reset_all ? set_sem_values(semid, 1, 1) : !semctl(semid, 0, SETVAL, 1);
        _exit(ok ? 0 : 1);
    }
    return wait_ipc_worker(setter);
}

bool reset_undo_test(decltype(STDIN_FILENO) semid, bool reset_all) {
    constexpr auto MINIOS_LAB_SYSVIPC_UNDO_START = 2;
    if (!set_sem_values(semid, MINIOS_LAB_SYSVIPC_UNDO_START, MINIOS_LAB_SYSVIPC_UNDO_START)) {
        return false;
    }
    const auto child = fork();
    if (!child) {
        _exit(reset_undo_worker(semid, reset_all) ? 0 : 1);
    }
    if (!wait_ipc_worker(child) || semctl(semid, 0, GETVAL) != 1) {
        return false;
    }
    return semctl(semid, 1, GETVAL) == (reset_all ? 1 : MINIOS_LAB_SYSVIPC_UNDO_START);
}

bool undo_range_worker(decltype(STDIN_FILENO) semid) {
    constexpr auto MINIOS_LAB_SYSVIPC_UNDO_LARGEST = 32767;
    constexpr auto MINIOS_LAB_SYSVIPC_UNDO_FLAGS = IPC_NOWAIT | SEM_UNDO;
    sembuf initial[] = {{0, -MINIOS_LAB_SYSVIPC_UNDO_LARGEST, MINIOS_LAB_SYSVIPC_UNDO_FLAGS}, {0, 1, IPC_NOWAIT}};
    if (semop(semid, initial, sizeof(initial) / sizeof(initial[0]))) {
        return false;
    }
    // The second operation would overflow the adjustment even though the
    // last operation cancels its effect on the same member.
    sembuf invalid[] = {{1, -1, MINIOS_LAB_SYSVIPC_UNDO_FLAGS},
                        {0, -1, MINIOS_LAB_SYSVIPC_UNDO_FLAGS},
                        {0, 1, MINIOS_LAB_SYSVIPC_UNDO_FLAGS}};
    if (!is_error(semop(semid, invalid, sizeof(invalid) / sizeof(invalid[0])), ERANGE)) {
        return false;
    }
    return semctl(semid, 0, GETVAL) == 1 && semctl(semid, 1, GETVAL) == 1;
}

bool undo_transactions(decltype(STDIN_FILENO) semid) {
    if (!reset_undo_test(semid, false) || !reset_undo_test(semid, true)) {
        return false;
    }
    constexpr auto MINIOS_LAB_SYSVIPC_UNDO_MAX_VALUE = 32767;
    if (!set_sem_values(semid, MINIOS_LAB_SYSVIPC_UNDO_MAX_VALUE, 1)) {
        return false;
    }
    const auto child = fork();
    if (!child) {
        _exit(undo_range_worker(semid) ? 0 : 1);
    }
    if (!wait_ipc_worker(child)) {
        return false;
    }
    return semctl(semid, 0, GETVAL) == MINIOS_LAB_SYSVIPC_UNDO_MAX_VALUE && semctl(semid, 1, GETVAL) == 1;
}

int32_t semaphore() {
    const auto semid = semget(MINIOS_LAB_SYSVIPC_SEM_KEY, 2, IPC_CREAT | IPC_EXCL | 0600);
    if (semid < 0) {
        return 1;
    }
    if (semget(MINIOS_LAB_SYSVIPC_SEM_KEY, 2, 0) != semid) {
        return 2;
    }
    if (!is_error(semget(MINIOS_LAB_SYSVIPC_SEM_KEY, 2, IPC_CREAT | IPC_EXCL | 0600), EEXIST)) {
        return 3;
    }
    if (!is_error(semget(MINIOS_LAB_SYSVIPC_SEM_KEY, 3, 0), EINVAL)) {
        return 4;
    }
    if (!is_error(semget(IPC_PRIVATE, 0, IPC_CREAT | 0600), EINVAL)) {
        return 5;
    }
    semid_ds status{};
    if (semctl(semid, 0, IPC_STAT, &status) != 0) {
        return 6;
    }
    if (status.sem_nsems != 2) {
        return 7;
    }
    if ((status.sem_perm.mode & 0777) != 0600) {
        return 8;
    }
    if (semctl(semid, 0, GETVAL) != 0) {
        return 9;
    }
    uint16_t values[2] = {7, 7};
    if (semctl(semid, 0, GETALL, values) != 0) {
        return 11;
    }
    if (values[0] != 0 || values[1] != 0) {
        return 12;
    }
    if (semctl(semid, 0, SETVAL, MINIOS_LAB_SYSVIPC_SEM_VALUE) != 0) {
        return 13;
    }
    if (semctl(semid, 0, GETVAL) != MINIOS_LAB_SYSVIPC_SEM_VALUE) {
        return 14;
    }
    if (!is_error(semctl(semid, 0, SETVAL, 32768), ERANGE)) {
        return 15;
    }
    if (!is_error(semctl(semid, 2, GETVAL), EINVAL)) {
        return 16;
    }
    if (!set_sem_values(semid, 1, 2)) {
        return 17;
    }
    memset(values, 0, sizeof(values));
    if (semctl(semid, 0, GETALL, values) != 0) {
        return 18;
    }
    if (values[0] != 1 || values[1] != 2) {
        return 19;
    }
    semid_ds update = status;
    update.sem_perm.mode = 0640;
    if (semctl(semid, 0, IPC_SET, &update) != 0) {
        return 20;
    }
    if (semctl(semid, 0, IPC_STAT, &status) != 0) {
        return 21;
    }
    if ((status.sem_perm.mode & 0777) != 0640) {
        return 22;
    }
    sembuf operation{};
    operation.sem_num = 0;
    operation.sem_op = -1;
    operation.sem_flg = IPC_NOWAIT;
    if (semop(semid, &operation, 1) != 0) {
        return 23;
    }
    if (semctl(semid, 0, GETVAL) != 0) {
        return 24;
    }
    if (!is_error(semop(semid, &operation, 1), EAGAIN)) {
        return 25;
    }
    operation.sem_op = 0;
    if (semop(semid, &operation, 1) != 0) {
        return 26;
    }
    operation.sem_num = 1;
    if (!is_error(semop(semid, &operation, 1), EAGAIN)) {
        return 27;
    }
    operation.sem_num = 1;
    operation.sem_op = 1;
    operation.sem_flg = 0;
    if (semop(semid, &operation, 1) != 0) {
        return 28;
    }
    if (semctl(semid, 1, GETVAL) != 3) {
        return 29;
    }
    if (semctl(semid, 0, GETPID) != getpid()) {
        return 30;
    }
    if (!set_sem_values(semid, 1, 0)) {
        return 31;
    }
    sembuf multi[2]{};
    multi[0].sem_num = 0;
    multi[0].sem_op = -1;
    multi[0].sem_flg = IPC_NOWAIT;
    multi[1].sem_num = 1;
    multi[1].sem_op = -1;
    multi[1].sem_flg = IPC_NOWAIT;
    if (!is_error(semop(semid, multi, 2), EAGAIN)) {
        return 32;
    }
    if (semctl(semid, 0, GETVAL) != 1 || semctl(semid, 1, GETVAL) != 0) {
        return 33;
    }
    if (!set_sem_values(semid, 1, 1)) {
        return 36;
    }
    if (semop(semid, multi, 2) != 0) {
        return 37;
    }
    if (semctl(semid, 0, GETVAL) != 0 || semctl(semid, 1, GETVAL) != 0) {
        return 38;
    }
    if (!set_sem_values(semid, 0, 0)) {
        return 39;
    }
    const auto child = fork();
    if (child < 0) {
        return 40;
    }
    if (!child) {
        _exit(semaphore_waiter(semid, false));
    }
    if (!wait_sem_count(semid, 0, GETNCNT, 1)) {
        return 41;
    }
    sembuf increment{};
    increment.sem_num = 0;
    increment.sem_op = 1;
    increment.sem_flg = 0;
    if (semop(semid, &increment, 1) != 0) {
        return 42;
    }
    int32_t child_status = 0;
    if (waitpid(child, &child_status, 0) != child) {
        return 43;
    }
    if (!WIFEXITED(child_status) || WEXITSTATUS(child_status) != 0) {
        return 44;
    }
    if (semctl(semid, 0, GETVAL) != 0) {
        return 45;
    }
    if (!set_sem_values(semid, 1, 0)) {
        return 46;
    }
    const auto zero_child = fork();
    if (zero_child < 0) {
        return 47;
    }
    if (!zero_child) {
        _exit(semaphore_waiter(semid, true));
    }
    if (!wait_sem_count(semid, 0, GETZCNT, 1)) {
        return 48;
    }
    sembuf decrement{};
    decrement.sem_num = 0;
    decrement.sem_op = -1;
    decrement.sem_flg = 0;
    if (semop(semid, &decrement, 1) != 0) {
        return 49;
    }
    int32_t zero_status = 0;
    if (waitpid(zero_child, &zero_status, 0) != zero_child) {
        return 50;
    }
    if (!WIFEXITED(zero_status) || WEXITSTATUS(zero_status) != 0) {
        return 51;
    }
    if (!set_sem_values(semid, 1, 0)) {
        return 52;
    }
    const auto undo_child = fork();
    if (undo_child < 0) {
        return 53;
    }
    if (!undo_child) {
        _exit(semaphore_undo_child(semid));
    }
    int32_t undo_status = 0;
    if (waitpid(undo_child, &undo_status, 0) != undo_child) {
        return 54;
    }
    if (!WIFEXITED(undo_status) || WEXITSTATUS(undo_status) != 0) {
        return 55;
    }
    if (semctl(semid, 0, GETVAL) != 1) {
        return 56;
    }
    if (!set_sem_values(semid, MINIOS_LAB_SYSVIPC_CLONE_UNDO_BASE, 0)) {
        return 63;
    }
    const auto shared_worker = fork();
    if (shared_worker < 0) {
        return 64;
    }
    if (!shared_worker) {
        _exit(semaphore_clone_shared_worker(semid));
    }
    int32_t shared_status = 0;
    if (waitpid(shared_worker, &shared_status, 0) != shared_worker) {
        return 65;
    }
    if (!WIFEXITED(shared_status) || WEXITSTATUS(shared_status) != 0) {
        return 66;
    }
    if (semctl(semid, 0, GETVAL) != MINIOS_LAB_SYSVIPC_CLONE_UNDO_BASE) {
        return 67;
    }
    if (semctl(semid, 0, GETPID) != shared_worker || semctl(semid, 1, GETPID) != getpid()) {
        constexpr auto MINIOS_LAB_SYSVIPC_UNDO_PID_ERROR = 73;
        return MINIOS_LAB_SYSVIPC_UNDO_PID_ERROR;
    }
    const auto copy_worker = fork();
    if (copy_worker < 0) {
        return 68;
    }
    if (!copy_worker) {
        _exit(semaphore_fork_copy_worker(semid));
    }
    int32_t copy_status = 0;
    if (waitpid(copy_worker, &copy_status, 0) != copy_worker) {
        return 69;
    }
    if (!WIFEXITED(copy_status) || WEXITSTATUS(copy_status) != 0) {
        return 70;
    }
    if (semctl(semid, 0, GETVAL) != MINIOS_LAB_SYSVIPC_CLONE_UNDO_BASE) {
        return 71;
    }
    if (!undo_transactions(semid)) {
        constexpr auto MINIOS_LAB_SYSVIPC_UNDO_TRANSACTION_ERROR = 72;
        return MINIOS_LAB_SYSVIPC_UNDO_TRANSACTION_ERROR;
    }
    if (!set_sem_values(semid, 0, 0)) {
        return 57;
    }
    sembuf down{};
    down.sem_num = 0;
    down.sem_op = -1;
    down.sem_flg = 0;
    timespec timeout{};
    timeout.tv_sec = 0;
    timeout.tv_nsec = MINIOS_LAB_SYSVIPC_TIMEOUT_NANOSECONDS;
    if (!is_error(syscall(SYS_semtimedop, semid, &down, 1, &timeout), EAGAIN)) {
        return 58;
    }
    sembuf invalid{};
    invalid.sem_num = 2;
    invalid.sem_op = 1;
    invalid.sem_flg = 0;
    if (!is_error(semop(semid, &invalid, 1), EFBIG)) {
        return 59;
    }
    if (semctl(semid, 0, IPC_RMID) != 0) {
        return 60;
    }
    if (!is_error(semctl(semid, 0, GETVAL), EINVAL)) {
        return 61;
    }
    if (!is_error(semget(MINIOS_LAB_SYSVIPC_SEM_KEY, 1, 0), ENOENT)) {
        return 62;
    }
    return 0;
}

int32_t namespace_child() {
    if (unshare(MINIOS_LAB_SYSVIPC_CLONE_NEWIPC_FLAG) != 0) {
        return 1;
    }
    if (!is_error(semget(MINIOS_LAB_SYSVIPC_SEM_KEY, 1, 0), ENOENT)) {
        return 2;
    }
    if (!is_error(shmget(MINIOS_LAB_SYSVIPC_SHM_KEY, 4096, 0), ENOENT)) {
        return 3;
    }
    const auto semid = semget(MINIOS_LAB_SYSVIPC_SEM_KEY, 1, IPC_CREAT | IPC_EXCL | 0600);
    if (semid < 0) {
        return 4;
    }
    if (semctl(semid, 0, SETVAL, 9) != 0) {
        return 5;
    }
    const auto shmid = shmget(MINIOS_LAB_SYSVIPC_SHM_KEY, 4096, IPC_CREAT | IPC_EXCL | 0600);
    if (shmid < 0) {
        return 6;
    }
    void* const mapping = shmat(shmid, nullptr, 0);
    if (mapping == reinterpret_cast<void*>(-1)) {
        return 7;
    }
    static_cast<uint8_t*>(mapping)[0] = 'C';
    if (shmdt(mapping) != 0) {
        return 8;
    }
    if (shmctl(shmid, IPC_RMID, nullptr) != 0) {
        return 9;
    }
    if (semctl(semid, 0, IPC_RMID) != 0) {
        return 10;
    }
    return 0;
}

int32_t namespace_isolation() {
    const auto semid = semget(MINIOS_LAB_SYSVIPC_SEM_KEY, 1, IPC_CREAT | IPC_EXCL | 0600);
    if (semid < 0) {
        return 1;
    }
    if (semctl(semid, 0, SETVAL, MINIOS_LAB_SYSVIPC_SEM_VALUE) != 0) {
        return 2;
    }
    const auto shmid = shmget(MINIOS_LAB_SYSVIPC_SHM_KEY, 4096, IPC_CREAT | IPC_EXCL | 0600);
    if (shmid < 0) {
        return 3;
    }
    void* const mapping = shmat(shmid, nullptr, 0);
    if (mapping == reinterpret_cast<void*>(-1)) {
        return 4;
    }
    static_cast<uint8_t*>(mapping)[0] = 'R';
    const auto child = fork();
    if (child < 0) {
        return 5;
    }
    if (!child) {
        _exit(namespace_child());
    }
    int32_t child_status = 0;
    if (waitpid(child, &child_status, 0) != child) {
        return 6;
    }
    if (!WIFEXITED(child_status) || WEXITSTATUS(child_status) != 0) {
        return 100 + (WIFEXITED(child_status) ? WEXITSTATUS(child_status) : 90);
    }
    if (semctl(semid, 0, GETVAL) != MINIOS_LAB_SYSVIPC_SEM_VALUE) {
        return 7;
    }
    if (static_cast<uint8_t*>(mapping)[0] != 'R') {
        return 8;
    }
    if (shmdt(mapping) != 0) {
        return 9;
    }
    if (shmctl(shmid, IPC_RMID, nullptr) != 0) {
        return 10;
    }
    if (semctl(semid, 0, IPC_RMID) != 0) {
        return 11;
    }
    return 0;
}

struct IpcIdentifiers {
    decltype(STDIN_FILENO) queue = -1;
    decltype(STDIN_FILENO) set = -1;
    decltype(STDIN_FILENO) segment = -1;

    ~IpcIdentifiers() {
        if (this->queue >= 0) {
            (void)msgctl(this->queue, IPC_RMID, nullptr);
        }
        if (this->set >= 0) {
            (void)semctl(this->set, 0, IPC_RMID);
        }
        if (this->segment >= 0) {
            (void)shmctl(this->segment, IPC_RMID, nullptr);
        }
    }
    IpcIdentifiers() = default;
    IpcIdentifiers(const IpcIdentifiers&) = delete;
    IpcIdentifiers& operator=(const IpcIdentifiers&) = delete;
};

bool shm_mapping_lifetime() {
    constexpr auto MINIOS_LAB_SYSVIPC_LIFETIME_MODE = IPC_CREAT | 0600;
    constexpr auto MINIOS_LAB_SYSVIPC_LIFETIME_PAGE_BYTES = MINIOS_LAB_SYSVIPC_STATUS_SHM_BYTES;
    IpcIdentifiers ids;
    ids.segment = shmget(IPC_PRIVATE, 1, MINIOS_LAB_SYSVIPC_LIFETIME_MODE);
    if (ids.segment < 0) {
        return false;
    }
    auto* const base = static_cast<uint_least8_t*>(shmat(ids.segment, nullptr, 0));
    if (base == MAP_FAILED) {
        return false;
    }
    *base = MINIOS_LAB_SYSVIPC_MARKER_BYTE;
    enum class Action {
        MINIOS_LAB_SYSVIPC_LIFETIME_DETACH,
        MINIOS_LAB_SYSVIPC_LIFETIME_UNMAP,
        MINIOS_LAB_SYSVIPC_LIFETIME_EXIT,
    };
    using enum Action;
    constexpr Action MINIOS_LAB_SYSVIPC_LIFETIME_ACTIONS[] = {
        MINIOS_LAB_SYSVIPC_LIFETIME_DETACH, MINIOS_LAB_SYSVIPC_LIFETIME_UNMAP, MINIOS_LAB_SYSVIPC_LIFETIME_EXIT};
    for (const auto action : MINIOS_LAB_SYSVIPC_LIFETIME_ACTIONS) {
        const auto child = fork();
        if (!child) {
            if (syscall(SYS_unshare, MINIOS_LAB_SYSVIPC_CLONE_NEWIPC_FLAG) || *base != MINIOS_LAB_SYSVIPC_MARKER_BYTE) {
                _exit(1);
            }
            if (action == MINIOS_LAB_SYSVIPC_LIFETIME_DETACH && shmdt(base)) {
                _exit(1);
            }
            if (action == MINIOS_LAB_SYSVIPC_LIFETIME_UNMAP && munmap(base, MINIOS_LAB_SYSVIPC_LIFETIME_PAGE_BYTES)) {
                _exit(1);
            }
            _exit(0);
        }
        shmid_ds status{};
        if (!wait_ipc_worker(child) || shmctl(ids.segment, IPC_STAT, &status)) {
            return false;
        }
        if (status.shm_nattch != 1 || status.shm_lpid != child) {
            return false;
        }
    }
    if (shmctl(ids.segment, IPC_RMID, nullptr)) {
        return false;
    }
    const auto removed = ids.segment;
    ids.segment = -1;
    if (munmap(base, MINIOS_LAB_SYSVIPC_LIFETIME_PAGE_BYTES)) {
        return false;
    }
    shmid_ds status{};
    return is_error(shmctl(removed, IPC_STAT, &status), EINVAL);
}

bool shm_detach_fragments() {
    constexpr auto MINIOS_LAB_SYSVIPC_FRAGMENT_PAGE_BYTES = MINIOS_LAB_SYSVIPC_STATUS_SHM_BYTES;
    constexpr auto MINIOS_LAB_SYSVIPC_FRAGMENT_PAGES = 5;
    constexpr auto MINIOS_LAB_SYSVIPC_FRAGMENT_BYTES =
        MINIOS_LAB_SYSVIPC_FRAGMENT_PAGE_BYTES * MINIOS_LAB_SYSVIPC_FRAGMENT_PAGES;
    constexpr auto MINIOS_LAB_SYSVIPC_FRAGMENT_MODE = IPC_CREAT | 0600;
    constexpr auto MINIOS_LAB_SYSVIPC_FRAGMENT_REPLACE = MAP_ANONYMOUS | MAP_PRIVATE | MAP_FIXED;
    IpcIdentifiers ids;
    ids.segment = shmget(IPC_PRIVATE, MINIOS_LAB_SYSVIPC_FRAGMENT_BYTES, MINIOS_LAB_SYSVIPC_FRAGMENT_MODE);
    if (ids.segment < 0) {
        return false;
    }
    auto* const base = static_cast<uint_least8_t*>(shmat(ids.segment, nullptr, 0));
    auto* const alias = static_cast<uint_least8_t*>(shmat(ids.segment, nullptr, 0));
    if (base == MAP_FAILED || alias == MAP_FAILED) {
        return false;
    }
    auto* const second = base + MINIOS_LAB_SYSVIPC_FRAGMENT_PAGE_BYTES;
    auto* const middle = second + MINIOS_LAB_SYSVIPC_FRAGMENT_PAGE_BYTES;
    auto* const fourth = middle + MINIOS_LAB_SYSVIPC_FRAGMENT_PAGE_BYTES;
    *second = MINIOS_LAB_SYSVIPC_MARKER_BYTE;
    *fourth = MINIOS_LAB_SYSVIPC_MARKER_BYTE;
    if (munmap(base, MINIOS_LAB_SYSVIPC_FRAGMENT_PAGE_BYTES) ||
        mprotect(fourth, MINIOS_LAB_SYSVIPC_FRAGMENT_PAGE_BYTES, PROT_READ)) {
        return false;
    }
    if (mmap(middle, MINIOS_LAB_SYSVIPC_FRAGMENT_PAGE_BYTES, PROT_READ | PROT_WRITE,
             MINIOS_LAB_SYSVIPC_FRAGMENT_REPLACE, -1, 0) != middle) {
        return false;
    }
    *middle = MINIOS_LAB_SYSVIPC_MARKER_BYTE;
    if (!is_error(shmdt(second), EINVAL) || shmdt(base)) {
        return false;
    }
    shmid_ds status{};
    if (shmctl(ids.segment, IPC_STAT, &status) || status.shm_nattch != 1) {
        return false;
    }
    if (*middle != MINIOS_LAB_SYSVIPC_MARKER_BYTE ||
        alias[MINIOS_LAB_SYSVIPC_FRAGMENT_PAGE_BYTES] != MINIOS_LAB_SYSVIPC_MARKER_BYTE) {
        return false;
    }
    if (!is_error(shmdt(base), EINVAL) || munmap(middle, MINIOS_LAB_SYSVIPC_FRAGMENT_PAGE_BYTES)) {
        return false;
    }
    return !shmdt(alias);
}

bool shm_attach_flags() {
    constexpr auto MINIOS_LAB_SYSVIPC_ATTACH_MODE = IPC_CREAT | 0700;
    constexpr auto MINIOS_LAB_SYSVIPC_ATTACH_PAGE_BYTES = MINIOS_LAB_SYSVIPC_STATUS_SHM_BYTES;
    constexpr auto MINIOS_LAB_SYSVIPC_ATTACH_REPLACE = 040000;
    constexpr auto MINIOS_LAB_SYSVIPC_ATTACH_EXEC = 0100000;
    constexpr auto MINIOS_LAB_SYSVIPC_ATTACH_RW = PROT_READ | PROT_WRITE;
    constexpr auto MINIOS_LAB_SYSVIPC_ATTACH_PAGES = 3;
    constexpr auto MINIOS_LAB_SYSVIPC_ATTACH_BYTES =
        MINIOS_LAB_SYSVIPC_ATTACH_PAGE_BYTES * MINIOS_LAB_SYSVIPC_ATTACH_PAGES;
    IpcIdentifiers ids;
    ids.segment = shmget(IPC_PRIVATE, MINIOS_LAB_SYSVIPC_ATTACH_PAGE_BYTES, MINIOS_LAB_SYSVIPC_ATTACH_MODE);
    if (ids.segment < 0) {
        return false;
    }
    const auto rejected = [&](void* address, decltype(STDIN_FILENO) flags) {
        return shmat(ids.segment, address, flags) == MAP_FAILED && errno == EINVAL;
    };
    if (!rejected(nullptr, MINIOS_LAB_SYSVIPC_ATTACH_REPLACE) ||
        !rejected(reinterpret_cast<void*>(1), SHM_RND | MINIOS_LAB_SYSVIPC_ATTACH_REPLACE)) {
        return false;
    }
    auto* const region = static_cast<uint_least8_t*>(mmap(
        nullptr, MINIOS_LAB_SYSVIPC_ATTACH_BYTES, MINIOS_LAB_SYSVIPC_ATTACH_RW, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0));
    if (region == MAP_FAILED) {
        return false;
    }
    auto* const target = region + MINIOS_LAB_SYSVIPC_ATTACH_PAGE_BYTES;
    auto* const right = target + MINIOS_LAB_SYSVIPC_ATTACH_PAGE_BYTES;
    *region = MINIOS_LAB_SYSVIPC_MARKER_BYTE;
    *target = MINIOS_LAB_SYSVIPC_MARKER_BYTE;
    *right = MINIOS_LAB_SYSVIPC_MARKER_BYTE;
    if (!rejected(target, 0) || !rejected(target + 1, MINIOS_LAB_SYSVIPC_ATTACH_REPLACE)) {
        return false;
    }
    if (*target != MINIOS_LAB_SYSVIPC_MARKER_BYTE ||
        shmat(ids.segment, target + 1, MINIOS_LAB_SYSVIPC_ATTACH_REPLACE | SHM_RND) != target) {
        return false;
    }
    const auto neighbors_intact = *region == MINIOS_LAB_SYSVIPC_MARKER_BYTE && *right == MINIOS_LAB_SYSVIPC_MARKER_BYTE;
    if (*target || !neighbors_intact) {
        return false;
    }
    *target = MINIOS_LAB_SYSVIPC_MARKER_BYTE;
    auto* const alias = shmat(ids.segment, nullptr, SHM_RDONLY | MINIOS_LAB_SYSVIPC_ATTACH_EXEC);
    if (alias == MAP_FAILED || *static_cast<const uint_least8_t*>(alias) != MINIOS_LAB_SYSVIPC_MARKER_BYTE) {
        return false;
    }
    if (!is_error(mprotect(alias, MINIOS_LAB_SYSVIPC_ATTACH_PAGE_BYTES, MINIOS_LAB_SYSVIPC_ATTACH_RW), EACCES)) {
        return false;
    }
    if (shmdt(alias) || shmdt(target)) {
        return false;
    }
    if (shmat(ids.segment, target, SHM_RDONLY) != target || *target != MINIOS_LAB_SYSVIPC_MARKER_BYTE) {
        return false;
    }
    if (shmdt(target) || munmap(region, MINIOS_LAB_SYSVIPC_ATTACH_BYTES)) {
        return false;
    }
    shmid_ds status{};
    return !shmctl(ids.segment, IPC_STAT, &status) && !status.shm_nattch;
}

struct IpcStatus {
    msqid_ds queue{};
    semid_ds set{};
    shmid_ds segment{};

    bool query(const IpcIdentifiers& ids) {
        if (msgctl(ids.queue, IPC_STAT, &this->queue) || semctl(ids.set, 0, IPC_STAT, &this->set)) {
            return false;
        }
        return shmctl(ids.segment, IPC_STAT, &this->segment) == 0;
    }

    bool check_ids(uid_t expected) const {
        const auto matches = [expected](const ipc_perm& permission) {
            const auto owner = permission.uid == expected && permission.gid == expected;
            const auto creator = permission.cuid == expected && permission.cgid == expected;
            return owner && creator;
        };
        const auto pair = matches(this->queue.msg_perm) && matches(this->set.sem_perm);
        return pair && matches(this->segment.shm_perm);
    }

    bool set_owner(const IpcIdentifiers& ids, uid_t uid, gid_t gid, bool valid) {
        const auto prepare = [&](ipc_perm& permission) {
            permission.uid = uid;
            permission.gid = gid;
            if (!valid) {
                permission.mode = 0;
            }
        };
        prepare(this->queue.msg_perm);
        prepare(this->set.sem_perm);
        prepare(this->segment.shm_perm);
        const auto expected = [valid](auto rc) { return valid ? rc == 0 : is_error(rc, EINVAL); };
        if (!expected(msgctl(ids.queue, IPC_SET, &this->queue))) {
            return false;
        }
        if (!expected(semctl(ids.set, 0, IPC_SET, &this->set))) {
            return false;
        }
        return expected(shmctl(ids.segment, IPC_SET, &this->segment));
    }
};

bool configure_ipc_user_map(const char* path, const char* text) {
    const auto fd = open(path, O_WRONLY);
    if (fd < 0) {
        return false;
    }
    const auto length = strlen(text);
    const auto count = write(fd, text, length);
    close(fd);
    return count >= 0 && static_cast<decltype(sizeof(text))>(count) == length;
}

bool ipc_user_child(const IpcIdentifiers& ids) {
    constexpr auto MINIOS_LAB_SYSVIPC_USER_NEW_FLAG = UINT64_C(0x10000000);
    constexpr auto MINIOS_LAB_SYSVIPC_USER_OVERFLOW_ID = 65534;
    constexpr auto MINIOS_LAB_SYSVIPC_USER_MAPPED_ID = 1000;
    constexpr char MINIOS_LAB_SYSVIPC_USER_UID_MAP[] = "/proc/self/uid_map";
    constexpr char MINIOS_LAB_SYSVIPC_USER_GID_MAP[] = "/proc/self/gid_map";
    constexpr char MINIOS_LAB_SYSVIPC_USER_SETGROUPS[] = "/proc/self/setgroups";
    constexpr char MINIOS_LAB_SYSVIPC_USER_MAP_ENTRY[] = "1000 0 1\n";
    constexpr char MINIOS_LAB_SYSVIPC_USER_DENY_GROUPS[] = "deny\n";
    if (syscall(SYS_unshare, MINIOS_LAB_SYSVIPC_USER_NEW_FLAG)) {
        return false;
    }
    IpcStatus status{};
    if (!status.query(ids) || !status.check_ids(MINIOS_LAB_SYSVIPC_USER_OVERFLOW_ID)) {
        return false;
    }
    if (!configure_ipc_user_map(MINIOS_LAB_SYSVIPC_USER_UID_MAP, MINIOS_LAB_SYSVIPC_USER_MAP_ENTRY) ||
        !configure_ipc_user_map(MINIOS_LAB_SYSVIPC_USER_SETGROUPS, MINIOS_LAB_SYSVIPC_USER_DENY_GROUPS)) {
        return false;
    }
    if (!configure_ipc_user_map(MINIOS_LAB_SYSVIPC_USER_GID_MAP, MINIOS_LAB_SYSVIPC_USER_MAP_ENTRY)) {
        return false;
    }
    if (!status.query(ids) || !status.check_ids(MINIOS_LAB_SYSVIPC_USER_MAPPED_ID)) {
        return false;
    }
    if (!status.set_owner(ids, MINIOS_LAB_SYSVIPC_USER_MAPPED_ID, 0, false) ||
        !status.set_owner(ids, 0, MINIOS_LAB_SYSVIPC_USER_MAPPED_ID, false)) {
        return false;
    }
    if (!status.query(ids) || !status.check_ids(MINIOS_LAB_SYSVIPC_USER_MAPPED_ID)) {
        return false;
    }
    return status.set_owner(ids, MINIOS_LAB_SYSVIPC_USER_MAPPED_ID, MINIOS_LAB_SYSVIPC_USER_MAPPED_ID, true);
}

bool ipc_user_projections() {
    constexpr auto MINIOS_LAB_SYSVIPC_USER_CREATE_MODE = IPC_CREAT | 0600;
    IpcIdentifiers ids;
    ids.queue = msgget(IPC_PRIVATE, MINIOS_LAB_SYSVIPC_USER_CREATE_MODE);
    ids.set = semget(IPC_PRIVATE, 1, MINIOS_LAB_SYSVIPC_USER_CREATE_MODE);
    ids.segment = shmget(IPC_PRIVATE, 1, MINIOS_LAB_SYSVIPC_USER_CREATE_MODE);
    IpcStatus status{};
    if (!status.query(ids) || !status.check_ids(0)) {
        return false;
    }
    if (!status.set_owner(ids, UINT32_MAX, 0, false) || !status.set_owner(ids, 0, UINT32_MAX, false)) {
        return false;
    }
    const auto child = fork();
    if (!child) {
        _exit(ipc_user_child(ids) ? 0 : 1);
    }
    if (!wait_ipc_worker(child)) {
        return false;
    }
    return status.query(ids) && status.check_ids(0);
}

bool ipc_pid_child(const IpcIdentifiers& ids) {
    msqid_ds queue{};
    shmid_ds segment{};
    if (getpid() != 1 || msgctl(ids.queue, IPC_STAT, &queue)) {
        return false;
    }
    if (queue.msg_lspid || semctl(ids.set, 0, GETPID)) {
        return false;
    }
    if (shmctl(ids.segment, IPC_STAT, &segment) || segment.shm_cpid) {
        return false;
    }
    auto type = INT64_C(0);
    if (msgrcv(ids.queue, &type, 0, 0, IPC_NOWAIT) != 0 || msgsnd(ids.queue, &type, 0, IPC_NOWAIT)) {
        return false;
    }
    sembuf zero{1, 0, IPC_NOWAIT};
    if (semop(ids.set, &zero, 1) || semctl(ids.set, 1, GETPID) != getpid()) {
        return false;
    }
    auto* const mapping = shmat(ids.segment, nullptr, 0);
    if (mapping == reinterpret_cast<void*>(-1) || shmdt(mapping)) {
        return false;
    }
    if (msgctl(ids.queue, IPC_STAT, &queue) || shmctl(ids.segment, IPC_STAT, &segment)) {
        return false;
    }
    const auto own_queue = queue.msg_lrpid == getpid() && queue.msg_lspid == getpid();
    return own_queue && segment.shm_lpid == getpid();
}

bool ipc_pid_projections() {
    constexpr auto MINIOS_LAB_SYSVIPC_PID_CREATE_MODE = IPC_CREAT | 0600;
    constexpr auto MINIOS_LAB_SYSVIPC_PID_MEMBERS = 2;
    constexpr auto MINIOS_LAB_SYSVIPC_PID_CLONE_FLAGS = UINT64_C(0x20000000) | SIGCHLD;
    IpcIdentifiers ids;
    ids.queue = msgget(IPC_PRIVATE, MINIOS_LAB_SYSVIPC_PID_CREATE_MODE);
    ids.set = semget(IPC_PRIVATE, MINIOS_LAB_SYSVIPC_PID_MEMBERS, MINIOS_LAB_SYSVIPC_PID_CREATE_MODE);
    ids.segment = shmget(IPC_PRIVATE, 1, MINIOS_LAB_SYSVIPC_PID_CREATE_MODE);
    if (ids.queue < 0 || ids.set < 0) {
        return false;
    }
    if (ids.segment < 0 || !set_sem_values(ids.set, 1, 0)) {
        return false;
    }
    if (!is_error(semctl(ids.set, MINIOS_LAB_SYSVIPC_PID_MEMBERS, GETPID), EINVAL)) {
        return false;
    }
    const auto type = INT64_C(1);
    if (msgsnd(ids.queue, &type, 0, IPC_NOWAIT)) {
        return false;
    }
    const auto child = syscall(SYS_clone, MINIOS_LAB_SYSVIPC_PID_CLONE_FLAGS, 0, 0, 0, 0);
    if (!child) {
        _exit(ipc_pid_child(ids) ? 0 : 1);
    }
    if (!wait_ipc_worker(static_cast<pid_t>(child))) {
        return false;
    }
    if (semctl(ids.set, 0, GETPID) != getpid() || semctl(ids.set, 1, GETPID) != child) {
        return false;
    }
    msqid_ds queue{};
    shmid_ds segment{};
    if (msgctl(ids.queue, IPC_STAT, &queue) || shmctl(ids.segment, IPC_STAT, &segment)) {
        return false;
    }
    const auto child_queue = queue.msg_lrpid == child && queue.msg_lspid == child;
    const auto shared = segment.shm_cpid == getpid() && segment.shm_lpid == child;
    return child_queue && shared;
}

bool message_capacity(decltype(STDIN_FILENO) queue) {
    constexpr auto MINIOS_LAB_SYSVIPC_QUEUE_TEXT_BYTES = 3;
    constexpr auto MINIOS_LAB_SYSVIPC_QUEUE_TWO_MESSAGES = 2;
    struct Message {
        decltype(INT64_C(0)) type = 1;
        char text[MINIOS_LAB_SYSVIPC_QUEUE_TEXT_BYTES]{};
    };
    Message message{};
    msginfo baseline{};
    if (msgctl(0, MSG_INFO, reinterpret_cast<msqid_ds*>(&baseline)) < 0) {
        return false;
    }
    msqid_ds status{};
    if (msgctl(queue, IPC_STAT, &status)) {
        return false;
    }
    const auto configure = [&](auto bytes) {
        status.msg_qbytes = bytes;
        return msgctl(queue, IPC_SET, &status) == 0;
    };
    if (!configure(0) || !is_error(msgsnd(queue, &message, 0, IPC_NOWAIT), EAGAIN)) {
        return false;
    }
    if (!configure(1) || !is_error(msgsnd(queue, &message, sizeof(message.text), IPC_NOWAIT), EAGAIN)) {
        return false;
    }
    if (msgsnd(queue, &message, 0, IPC_NOWAIT) || !is_error(msgsnd(queue, &message, 0, IPC_NOWAIT), EAGAIN)) {
        return false;
    }
    if (!configure(sizeof(message.text)) || msgsnd(queue, &message, sizeof(message.text), IPC_NOWAIT)) {
        return false;
    }
    if (!configure(0) || msgctl(queue, IPC_STAT, &status)) {
        return false;
    }
    if (status.msg_qbytes || status.msg_qnum != MINIOS_LAB_SYSVIPC_QUEUE_TWO_MESSAGES) {
        return false;
    }
    msginfo active{};
    if (msgctl(0, MSG_INFO, reinterpret_cast<msqid_ds*>(&active)) < 0 || active.msgpool != baseline.msgpool) {
        return false;
    }
    if (active.msgmap != baseline.msgmap + MINIOS_LAB_SYSVIPC_QUEUE_TWO_MESSAGES ||
        active.msgtql != baseline.msgtql + MINIOS_LAB_SYSVIPC_QUEUE_TEXT_BYTES) {
        return false;
    }
    if (msgrcv(queue, &message, 0, 0, IPC_NOWAIT) != 0 ||
        msgrcv(queue, &message, sizeof(message.text), 0, IPC_NOWAIT) != MINIOS_LAB_SYSVIPC_QUEUE_TEXT_BYTES) {
        return false;
    }
    if (msgctl(0, MSG_INFO, reinterpret_cast<msqid_ds*>(&active)) < 0) {
        return false;
    }
    return active.msgmap == baseline.msgmap && active.msgtql == baseline.msgtql;
}

bool message_limits() {
    constexpr auto MINIOS_LAB_SYSVIPC_QUEUE_MODE = 0600;
    const auto queue = msgget(IPC_PRIVATE, IPC_CREAT | MINIOS_LAB_SYSVIPC_QUEUE_MODE);
    if (queue < 0) {
        return false;
    }
    const auto valid = message_capacity(queue);
    return !msgctl(queue, IPC_RMID, nullptr) && valid;
}

bool ipc_usage_statistics() {
    constexpr auto MINIOS_LAB_SYSVIPC_USAGE_MODE = IPC_CREAT | 0600;
    constexpr auto MINIOS_LAB_SYSVIPC_USAGE_MEMBERS = 3;
    constexpr auto MINIOS_LAB_SYSVIPC_USAGE_PAGE_BYTES = 4096;
    constexpr auto MINIOS_LAB_SYSVIPC_USAGE_PAGES = 2;
    const auto read_shm = [](shm_info& info) { return shmctl(0, SHM_INFO, reinterpret_cast<shmid_ds*>(&info)) >= 0; };
    seminfo old_sem{};
    shm_info old_shm{};
    if (semctl(0, 0, SEM_INFO, &old_sem) < 0 || !read_shm(old_shm)) {
        return false;
    }
    IpcIdentifiers ids;
    ids.set = semget(IPC_PRIVATE, MINIOS_LAB_SYSVIPC_USAGE_MEMBERS, MINIOS_LAB_SYSVIPC_USAGE_MODE);
    ids.segment = shmget(IPC_PRIVATE, MINIOS_LAB_SYSVIPC_USAGE_PAGE_BYTES + 1, MINIOS_LAB_SYSVIPC_USAGE_MODE);
    if (ids.set < 0 || ids.segment < 0) {
        return false;
    }
    seminfo active{};
    if (semctl(0, 0, SEM_INFO, &active) < 0 || active.semusz != old_sem.semusz + 1) {
        return false;
    }
    if (active.semaem != old_sem.semaem + MINIOS_LAB_SYSVIPC_USAGE_MEMBERS || active.semmap != old_sem.semmap) {
        return false;
    }
    shm_info usage{};
    if (!read_shm(usage) || usage.shm_tot != old_shm.shm_tot + MINIOS_LAB_SYSVIPC_USAGE_PAGES) {
        return false;
    }
    if (usage.shm_rss != old_shm.shm_rss || usage.__used_ids != old_shm.__used_ids + 1) {
        return false;
    }
    auto* const address = shmat(ids.segment, nullptr, 0);
    if (address == reinterpret_cast<void*>(-1)) {
        return false;
    }
    auto* const bytes = static_cast<volatile uint_least8_t*>(address);
    bytes[MINIOS_LAB_SYSVIPC_USAGE_PAGE_BYTES] = 1;
    const auto single = read_shm(usage) && usage.shm_rss == old_shm.shm_rss + 1;
    bytes[0] = 1;
    const auto both = read_shm(usage) && usage.shm_rss == old_shm.shm_rss + MINIOS_LAB_SYSVIPC_USAGE_PAGES;
    if (shmdt(address) || !single) {
        return false;
    }
    if (!both || !read_shm(usage)) {
        return false;
    }
    return usage.shm_rss == old_shm.shm_rss + MINIOS_LAB_SYSVIPC_USAGE_PAGES;
}

int32_t status_commands() {
    const auto msgid = msgget(MINIOS_LAB_SYSVIPC_STATUS_MSG_KEY, IPC_CREAT | IPC_EXCL | 0600);
    if (msgid < 0) {
        return 1;
    }
    msginfo msg_info{};
    const auto msg_high = msgctl(0, IPC_INFO, reinterpret_cast<msqid_ds*>(&msg_info));
    if (msg_high < 0) {
        return 2;
    }
    if (msg_info.msgmax <= 0 || msg_info.msgmnb <= 0) {
        return 3;
    }
    if (msg_info.msgmni <= 0) {
        return 3;
    }
    msginfo msg_active{};
    if (msgctl(0, MSG_INFO, reinterpret_cast<msqid_ds*>(&msg_active)) < 0) {
        return 4;
    }
    if (msg_active.msgpool < 1) {
        return 5;
    }
    bool msg_found = false;
    msqid_ds msg_status{};
    for (int32_t index = 0; index <= msg_high && index < MINIOS_LAB_SYSVIPC_STATUS_SCAN_LIMIT; ++index) {
        if (msgctl(index, MSG_STAT, &msg_status) == msgid) {
            msg_found = true;
            break;
        }
    }
    if (!msg_found) {
        return 6;
    }
    if ((msg_status.msg_perm.mode & 0777) != 0600) {
        return 7;
    }
    if (msgctl(msgid, IPC_RMID, nullptr) != 0) {
        return 8;
    }

    const auto semid = semget(MINIOS_LAB_SYSVIPC_STATUS_SEM_KEY, 2, IPC_CREAT | IPC_EXCL | 0600);
    if (semid < 0) {
        return 9;
    }
    seminfo sem_info{};
    const auto sem_high = semctl(0, 0, IPC_INFO, &sem_info);
    if (sem_high < 0) {
        return 10;
    }
    if (sem_info.semmni <= 0 || sem_info.semmsl <= 0) {
        return 11;
    }
    if (sem_info.semvmx <= 0) {
        return 11;
    }
    seminfo sem_active{};
    if (semctl(0, 0, SEM_INFO, &sem_active) < 0) {
        return 12;
    }
    if (sem_active.semmap < 1) {
        return 13;
    }
    bool sem_found = false;
    semid_ds sem_status{};
    for (int32_t index = 0; index <= sem_high && index < MINIOS_LAB_SYSVIPC_STATUS_SCAN_LIMIT; ++index) {
        if (semctl(index, 0, SEM_STAT, &sem_status) == semid) {
            sem_found = true;
            break;
        }
    }
    if (!sem_found) {
        return 14;
    }
    if (sem_status.sem_nsems != 2) {
        return 15;
    }
    if (semctl(semid, 0, IPC_RMID) != 0) {
        return 16;
    }

    const auto shmid =
        shmget(MINIOS_LAB_SYSVIPC_STATUS_SHM_KEY, MINIOS_LAB_SYSVIPC_STATUS_SHM_BYTES, IPC_CREAT | IPC_EXCL | 0600);
    if (shmid < 0) {
        return 17;
    }
    shminfo shm_control{};
    const auto shm_high = shmctl(0, IPC_INFO, reinterpret_cast<shmid_ds*>(&shm_control));
    if (shm_high < 0) {
        return 18;
    }
    if (shm_control.shmmax == 0 || shm_control.shmmni == 0) {
        return 19;
    }
    if (shm_control.shmall == 0) {
        return 19;
    }
    shm_info shm_active{};
    if (shmctl(0, SHM_INFO, reinterpret_cast<shmid_ds*>(&shm_active)) < 0) {
        return 20;
    }
    if (shm_active.__used_ids < 1 || shm_active.shm_tot < 1) {
        return 21;
    }
    bool shm_found = false;
    shmid_ds shm_status{};
    for (int32_t index = 0; index <= shm_high && index < MINIOS_LAB_SYSVIPC_STATUS_SCAN_LIMIT; ++index) {
        if (shmctl(index, SHM_STAT, &shm_status) == shmid) {
            shm_found = true;
            break;
        }
    }
    if (!shm_found) {
        return 22;
    }
    if (shm_status.shm_segsz != static_cast<size_t>(MINIOS_LAB_SYSVIPC_STATUS_SHM_BYTES)) {
        return 23;
    }
    if (shmctl(shmid, SHM_LOCK, nullptr) != 0) {
        return 24;
    }
    if (shmctl(shmid, IPC_STAT, &shm_status) != 0) {
        return 25;
    }
    if ((shm_status.shm_perm.mode & SHM_LOCKED) == 0) {
        return 26;
    }
    if (shmctl(shmid, SHM_UNLOCK, nullptr) != 0) {
        return 27;
    }
    if (shmctl(shmid, IPC_STAT, &shm_status) != 0) {
        return 28;
    }
    if ((shm_status.shm_perm.mode & SHM_LOCKED) != 0) {
        return 29;
    }
    if (shmctl(shmid, IPC_RMID, nullptr) != 0) {
        return 30;
    }
    return 0;
}

int32_t run_tests() {
    const auto shared = shared_memory();
    if (shared) {
        return shared;
    }
    const auto semaphore_result = semaphore();
    if (semaphore_result) {
        return 200 + semaphore_result;
    }
    const auto namespace_result = namespace_isolation();
    if (namespace_result) {
        return 400 + namespace_result;
    }
    if (!message_limits()) {
        constexpr auto MINIOS_LAB_SYSVIPC_QUEUE_LIMIT_ERROR = 650;
        return MINIOS_LAB_SYSVIPC_QUEUE_LIMIT_ERROR;
    }
    if (!ipc_pid_projections()) {
        constexpr auto MINIOS_LAB_SYSVIPC_PID_PROJECTION_ERROR = 651;
        return MINIOS_LAB_SYSVIPC_PID_PROJECTION_ERROR;
    }
    if (!ipc_user_projections()) {
        constexpr auto MINIOS_LAB_SYSVIPC_USER_PROJECTION_ERROR = 653;
        return MINIOS_LAB_SYSVIPC_USER_PROJECTION_ERROR;
    }
    if (!ipc_usage_statistics()) {
        constexpr auto MINIOS_LAB_SYSVIPC_USAGE_ERROR = 652;
        return MINIOS_LAB_SYSVIPC_USAGE_ERROR;
    }
    if (!shm_attach_flags()) {
        constexpr auto MINIOS_LAB_SYSVIPC_ATTACH_ERROR = 654;
        return MINIOS_LAB_SYSVIPC_ATTACH_ERROR;
    }
    if (!shm_detach_fragments()) {
        constexpr auto MINIOS_LAB_SYSVIPC_FRAGMENT_ERROR = 655;
        return MINIOS_LAB_SYSVIPC_FRAGMENT_ERROR;
    }
    if (!shm_mapping_lifetime()) {
        constexpr auto MINIOS_LAB_SYSVIPC_LIFETIME_ERROR = 656;
        return MINIOS_LAB_SYSVIPC_LIFETIME_ERROR;
    }
    const auto status_result = status_commands();
    if (status_result) {
        return 600 + status_result;
    }
    return report("sysvipc-ok\n");
}

}  // namespace

bool realtime_status(time_t earliest) {
    constexpr auto MINIOS_LAB_SYSVIPC_CLOCK_CREATE_MODE = IPC_CREAT | 0600;
    IpcIdentifiers ids;
    ids.queue = msgget(IPC_PRIVATE, MINIOS_LAB_SYSVIPC_CLOCK_CREATE_MODE);
    ids.set = semget(IPC_PRIVATE, 1, MINIOS_LAB_SYSVIPC_CLOCK_CREATE_MODE);
    ids.segment = shmget(IPC_PRIVATE, 1, MINIOS_LAB_SYSVIPC_CLOCK_CREATE_MODE);
    IpcStatus status{};
    if (!status.query(ids)) {
        return false;
    }
    if (status.queue.msg_stime || status.queue.msg_rtime) {
        return false;
    }
    const auto attached = status.segment.shm_atime || status.segment.shm_dtime;
    if (status.set.sem_otime || attached) {
        return false;
    }
    auto type = INT64_C(1);
    if (msgsnd(ids.queue, &type, 0, IPC_NOWAIT) || msgrcv(ids.queue, &type, 0, 0, IPC_NOWAIT)) {
        return false;
    }
    sembuf change{0, 1, IPC_NOWAIT};
    if (semop(ids.set, &change, 1)) {
        return false;
    }
    auto* const address = shmat(ids.segment, nullptr, 0);
    if (address == MAP_FAILED || shmdt(address)) {
        return false;
    }
    timespec latest{};
    if (!status.query(ids) || clock_gettime(CLOCK_REALTIME, &latest)) {
        return false;
    }
    const time_t recorded[] = {status.queue.msg_ctime,   status.queue.msg_stime,  status.queue.msg_rtime,
                               status.set.sem_ctime,     status.set.sem_otime,    status.segment.shm_ctime,
                               status.segment.shm_atime, status.segment.shm_dtime};
    for (const auto seconds : recorded) {
        if (seconds < earliest || seconds > latest.tv_sec) {
            return false;
        }
    }
    return true;
}

int32_t run(int32_t argc, char** argv) {
    if (argc != 2) {
        return -1;
    }
    if (!strcmp(argv[1], "sysvipc")) {
        return run_tests();
    }
    return -1;
}

}  // namespace sysvipc_tests
