#include <errno.h>
#include <fcntl.h>
#include <sched.h>
#include <signal.h>
#include <stdint.h>
#include <string.h>
#include <termios.h>
#include <unistd.h>

#include <sys/ioctl.h>
#include <sys/wait.h>

#include <linux-lab/tty.hpp>

namespace tty_tests {
namespace {
constexpr int32_t MINIOS_LAB_TTY_SPIN_LIMIT = 1000000;
volatile sig_atomic_t g_tty_interrupted = 0;

int32_t report(const char* line) {
    const auto size = strlen(line);
    const auto n = write(STDOUT_FILENO, line, size);
    return n == static_cast<ssize_t>(size) ? 0 : 99;
}

void interrupt_handler(int32_t) {
    g_tty_interrupted = 1;
}

bool write_all(int32_t fd, const char* data, size_t length) {
    while (length) {
        const auto n = write(fd, data, length);
        if (n <= 0) {
            return false;
        }
        data += n;
        length -= static_cast<size_t>(n);
    }
    return true;
}

bool read_exact(int32_t fd, char* data, size_t length) {
    while (length) {
        const auto n = read(fd, data, length);
        if (n <= 0) {
            return false;
        }
        data += n;
        length -= static_cast<size_t>(n);
    }
    return true;
}

bool format_slave_path(uint32_t index, char* path, size_t capacity) {
    constexpr char MINIOS_LAB_TTY_SLAVE_PREFIX[] = "/dev/pts/";
    const auto prefix = strlen(MINIOS_LAB_TTY_SLAVE_PREFIX);
    if (prefix + 12 >= capacity) {
        return false;
    }
    memcpy(path, MINIOS_LAB_TTY_SLAVE_PREFIX, prefix);
    char digits[12]{};
    size_t count = 0;
    do {
        digits[count++] = static_cast<char>('0' + index % 10);
        index /= 10;
    } while (index);
    for (size_t i = 0; i < count; ++i) {
        path[prefix + i] = digits[count - 1 - i];
    }
    path[prefix + count] = '\0';
    return true;
}

int32_t basic_io() {
    const auto master = open("/dev/ptmx", O_RDWR | O_NOCTTY);
    if (master < 0) {
        return 1;
    }
    int32_t unlock = 0;
    if (ioctl(master, TIOCSPTLCK, &unlock) != 0) {
        return 2;
    }
    uint32_t index = 0;
    if (ioctl(master, TIOCGPTN, &index) != 0) {
        return 3;
    }
    char slave_path[32]{};
    if (!format_slave_path(index, slave_path, sizeof(slave_path))) {
        return 4;
    }
    const auto slave = open(slave_path, O_RDWR | O_NOCTTY);
    if (slave < 0) {
        return 5;
    }
    if (!isatty(slave) || !isatty(master)) {
        return 6;
    }
    struct termios saved{};
    if (tcgetattr(slave, &saved) != 0) {
        return 7;
    }
    struct termios raw = saved;
    cfmakeraw(&raw);
    if (tcsetattr(slave, TCSANOW, &raw) != 0) {
        return 8;
    }
    if (!write_all(master, "ping", 4)) {
        return 9;
    }
    char buffer[32]{};
    if (!read_exact(slave, buffer, 4) || memcmp(buffer, "ping", 4) != 0) {
        return 10;
    }
    if (!write_all(slave, "pong", 4)) {
        return 11;
    }
    if (!read_exact(master, buffer, 4) || memcmp(buffer, "pong", 4) != 0) {
        return 12;
    }
    if (tcsetattr(slave, TCSANOW, &saved) != 0) {
        return 13;
    }
    if (!write_all(master, "hey\n", 4)) {
        return 14;
    }
    if (!read_exact(slave, buffer, 4) || memcmp(buffer, "hey\n", 4) != 0) {
        return 15;
    }
    if (!read_exact(master, buffer, 5) || memcmp(buffer, "hey\r\n", 5) != 0) {
        return 16;
    }
    close(slave);
    close(master);
    return 0;
}

int32_t controlling() {
    const auto master = open("/dev/ptmx", O_RDWR | O_NOCTTY);
    if (master < 0) {
        return 1;
    }
    int32_t unlock = 0;
    if (ioctl(master, TIOCSPTLCK, &unlock) != 0) {
        return 2;
    }
    uint32_t index = 0;
    if (ioctl(master, TIOCGPTN, &index) != 0) {
        return 3;
    }
    char slave_path[32]{};
    if (!format_slave_path(index, slave_path, sizeof(slave_path))) {
        return 4;
    }
    const auto slave = open(slave_path, O_RDWR | O_NOCTTY);
    if (slave < 0) {
        return 5;
    }
    int32_t ready_pipe[2];
    int32_t done_pipe[2];
    if (pipe(ready_pipe) != 0 || pipe(done_pipe) != 0) {
        return 6;
    }
    const auto child = fork();
    if (child < 0) {
        return 7;
    }
    if (!child) {
        close(master);
        close(ready_pipe[0]);
        close(done_pipe[0]);
        if (setsid() < 0) {
            _exit(1);
        }
        if (ioctl(slave, TIOCSCTTY, 0) != 0) {
            _exit(2);
        }
        const auto foreground = tcgetpgrp(slave);
        if (foreground != getpgrp() || foreground != getpid()) {
            _exit(3);
        }
        const auto controlling_tty = open("/dev/tty", O_RDWR | O_NOCTTY);
        if (controlling_tty < 0 || !isatty(controlling_tty)) {
            _exit(4);
        }
        if (tcgetpgrp(controlling_tty) != foreground) {
            _exit(5);
        }
        close(controlling_tty);
        struct sigaction action{};
        action.sa_handler = interrupt_handler;
        sigemptyset(&action.sa_mask);
        if (sigaction(SIGINT, &action, nullptr) != 0) {
            _exit(6);
        }
        if (write(ready_pipe[1], "r", 1) != 1) {
            _exit(7);
        }
        for (int32_t spin = 0; spin < MINIOS_LAB_TTY_SPIN_LIMIT && !g_tty_interrupted; ++spin) {
            sched_yield();
        }
        if (!g_tty_interrupted) {
            _exit(8);
        }
        if (write(done_pipe[1], "d", 1) != 1) {
            _exit(9);
        }
        close(slave);
        _exit(0);
    }
    close(ready_pipe[1]);
    close(done_pipe[1]);
    char marker = 0;
    if (read(ready_pipe[0], &marker, 1) != 1 || marker != 'r') {
        return 8;
    }
    if (!write_all(master, "\x03", 1)) {
        return 9;
    }
    if (read(done_pipe[0], &marker, 1) != 1 || marker != 'd') {
        return 10;
    }
    int32_t status = 0;
    if (waitpid(child, &status, 0) != child) {
        return 11;
    }
    close(ready_pipe[0]);
    close(done_pipe[0]);
    close(slave);
    close(master);
    if (!WIFEXITED(status) || WEXITSTATUS(status) != 0) {
        return 12;
    }
    return 0;
}

int32_t background_job(int32_t master, int32_t slave) {
    int32_t continue_pipe[2];
    if (pipe(continue_pipe) != 0) {
        return 1;
    }
    const auto session = fork();
    if (session < 0) {
        return 2;
    }
    if (!session) {
        close(master);
        close(continue_pipe[0]);
        if (setsid() < 0) {
            _exit(1);
        }
        if (ioctl(slave, TIOCSCTTY, 0) != 0) {
            _exit(2);
        }
        const auto worker = fork();
        if (worker < 0) {
            _exit(3);
        }
        if (!worker) {
            close(continue_pipe[1]);
            if (setpgid(0, 0) != 0) {
                _exit(4);
            }
            char byte = 0;
            ssize_t count = -1;
            for (int32_t attempt = 0; attempt < 8; ++attempt) {
                count = read(slave, &byte, 1);
                if (count == 1) {
                    break;
                }
                if (count < 0 && errno == EINTR) {
                    continue;
                }
                break;
            }
            _exit(count == 1 && byte == 'Z' ? 0 : 5);
        }
        if (setpgid(worker, worker) != 0) {
            _exit(6);
        }
        int32_t status = 0;
        const auto stopped = waitpid(worker, &status, WUNTRACED);
        if (stopped != worker || !WIFSTOPPED(status)) {
            _exit(7);
        }
        if (WSTOPSIG(status) != SIGTTIN) {
            _exit(7);
        }
        if (tcsetpgrp(slave, worker) != 0 || tcgetpgrp(slave) != worker) {
            _exit(8);
        }
        if (kill(worker, SIGCONT) != 0) {
            _exit(9);
        }
        if (write(continue_pipe[1], "c", 1) != 1) {
            _exit(10);
        }
        if (waitpid(worker, &status, 0) != worker) {
            _exit(11);
        }
        if (!WIFEXITED(status) || WEXITSTATUS(status) != 0) {
            _exit(12);
        }
        close(continue_pipe[1]);
        _exit(0);
    }
    close(continue_pipe[1]);
    char marker = 0;
    if (read(continue_pipe[0], &marker, 1) != 1 || marker != 'c') {
        return 3;
    }
    if (!write_all(master, "Z", 1)) {
        return 4;
    }
    int32_t status = 0;
    if (waitpid(session, &status, 0) != session) {
        return 5;
    }
    close(continue_pipe[0]);
    if (!WIFEXITED(status) || WEXITSTATUS(status) != 0) {
        return 6;
    }
    return 0;
}

int32_t job_control() {
    const auto master = open("/dev/ptmx", O_RDWR | O_NOCTTY);
    if (master < 0) {
        return 1;
    }
    int32_t unlock = 0;
    if (ioctl(master, TIOCSPTLCK, &unlock) != 0) {
        return 2;
    }
    uint32_t index = 0;
    if (ioctl(master, TIOCGPTN, &index) != 0) {
        return 3;
    }
    char slave_path[32]{};
    if (!format_slave_path(index, slave_path, sizeof(slave_path))) {
        return 4;
    }
    const auto slave = open(slave_path, O_RDWR | O_NOCTTY);
    if (slave < 0) {
        return 5;
    }
    struct termios raw{};
    if (tcgetattr(slave, &raw) != 0) {
        return 6;
    }
    cfmakeraw(&raw);
    if (tcsetattr(slave, TCSANOW, &raw) != 0) {
        return 7;
    }
    const auto result = background_job(master, slave);
    close(slave);
    close(master);
    if (result) {
        return 10 + result;
    }
    return 0;
}

int32_t devices() {
    const auto null_fd = open("/dev/null", O_RDWR);
    if (null_fd < 0) {
        return 1;
    }
    const auto written = write(null_fd, "discard", 7);
    char buffer[4]{};
    const auto read_count = read(null_fd, buffer, sizeof(buffer));
    close(null_fd);
    if (written != 7 || read_count != 0) {
        return 2;
    }
    const auto zero_fd = open("/dev/zero", O_RDONLY);
    if (zero_fd < 0) {
        return 3;
    }
    memset(buffer, 0x55, sizeof(buffer));
    const auto zero_count = read(zero_fd, buffer, sizeof(buffer));
    close(zero_fd);
    if (zero_count != sizeof(buffer)) {
        return 4;
    }
    for (const auto byte : buffer) {
        if (byte != 0) {
            return 5;
        }
    }
    return 0;
}
}  // namespace

int32_t run(int32_t argc, char** argv) {
    if (argc != 2 || strcmp(argv[1], "tty") != 0) {
        return -1;
    }
    const auto devs = devices();
    if (devs) {
        return devs;
    }
    const auto io = basic_io();
    if (io) {
        return 20 + io;
    }
    const auto control = controlling();
    if (control) {
        return 60 + control;
    }
    const auto job = job_control();
    if (job) {
        return 90 + job;
    }
    return report("tty-ok\n");
}
}  // namespace tty_tests
