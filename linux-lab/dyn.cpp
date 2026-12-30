#include <stdint.h>
#include <string.h>
#include <unistd.h>

#include <sys/auxv.h>

extern "C" int dyn_answer(int value);

int main() {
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
