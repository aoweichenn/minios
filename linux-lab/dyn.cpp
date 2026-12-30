#include <fcntl.h>
#include <stdint.h>
#include <string.h>
#include <unistd.h>

#include <sys/auxv.h>

extern "C" int dyn_answer(int value);

int main(int argc, char** argv) {
    if (argc >= 4 && strcmp(argv[1], "corehelper") == 0) {
        const auto out = open(argv[2], O_CREAT | O_WRONLY | O_TRUNC, 0600);
        if (out < 0) {
            return 10;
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
            ssize_t offset = 0;
            while (offset < count) {
                const auto written = write(out, buffer + offset, static_cast<size_t>(count - offset));
                if (written <= 0) {
                    ok = false;
                    break;
                }
                offset += written;
            }
            if (!ok) {
                break;
            }
        }
        close(out);
        if (!ok) {
            return 11;
        }
        const auto done = open(argv[3], O_CREAT | O_WRONLY | O_TRUNC, 0600);
        if (done < 0) {
            return 12;
        }
        constexpr char MINIOS_LAB_DYNAMIC_HELPER_DONE[] = "dynamic-helper\n";
        const auto done_length = strlen(MINIOS_LAB_DYNAMIC_HELPER_DONE);
        const auto wrote_done =
            write(done, MINIOS_LAB_DYNAMIC_HELPER_DONE, done_length) == static_cast<ssize_t>(done_length);
        close(done);
        return wrote_done ? 0 : 13;
    }
    if (dyn_answer(1) != 42) {
        return 1;
    }
    if (getauxval(AT_BASE) == 0 || getauxval(AT_ENTRY) == 0) {
        return 2;
    }
    constexpr char MINIOS_LAB_DYNAMIC_MESSAGE_TEXT[] = "dyn-ok\n";
    const auto length = strlen(MINIOS_LAB_DYNAMIC_MESSAGE_TEXT);
    return write(STDOUT_FILENO, MINIOS_LAB_DYNAMIC_MESSAGE_TEXT, length) == static_cast<ssize_t>(length) ? 0 : 3;
}
