#include <fcntl.h>
#include <stdint.h>
#include <string.h>
#include <unistd.h>

#include <sys/wait.h>

#include <linux-lab/compile.hpp>

namespace compile_tests {
namespace {
constexpr char MINIOS_LAB_COMPILE_SOURCE_TEXT[] =
    "#include <string.h>\n"
    "#include <unistd.h>\n"
    "int main(void) {\n"
    "    static const char text[] = \"guest-c-ok\\n\";\n"
    "    static const char expected[] = \"guest-c-ok\\n\";\n"
    "    const unsigned long length = strlen(text);\n"
    "    if (strcmp(text, expected) != 0) {\n"
    "        return 1;\n"
    "    }\n"
    "    return write(STDOUT_FILENO, text, length) == (long)length ? 0 : 2;\n"
    "}\n";
constexpr char MINIOS_LAB_COMPILE_SOURCE_PATH[] = "/tmp/guest.c";
constexpr char MINIOS_LAB_COMPILE_OUTPUT_PATH[] = "/tmp/guest-out";
constexpr char MINIOS_LAB_COMPILE_OK_LINE[] = "compile-ok\n";

int32_t wait_program(const char* path, char* const args[]) {
    const auto child = fork();
    if (child < 0) {
        return 20;
    }
    if (!child) {
        execve(path, args, nullptr);
        _exit(127);
    }
    int32_t status = 0;
    if (waitpid(child, &status, 0) != child) {
        return 21;
    }
    if (!WIFEXITED(status) || WEXITSTATUS(status) != 0) {
        return 22;
    }
    return 0;
}
}  // namespace

int32_t run(int32_t argc, char** argv) {
    if (argc != 2 || strcmp(argv[1], "compile") != 0) {
        return -1;
    }
    const auto source = open(MINIOS_LAB_COMPILE_SOURCE_PATH, O_WRONLY | O_CREAT | O_TRUNC, 0644);
    if (source < 0) {
        return 1;
    }
    const auto length = strlen(MINIOS_LAB_COMPILE_SOURCE_TEXT);
    size_t written = 0;
    while (written < length) {
        const auto count = write(source, MINIOS_LAB_COMPILE_SOURCE_TEXT + written, length - written);
        if (count <= 0) {
            close(source);
            return 2;
        }
        written += static_cast<size_t>(count);
    }
    if (close(source) != 0) {
        return 3;
    }
    char tcc[] = "/usr/bin/tcc";
    char library[] = "-B/usr/lib";
    char include[] = "-I/usr/include";
    char link[] = "-L/usr/lib";
    char output[] = "-o";
    char output_path[] = "/tmp/guest-out";
    char source_path[] = "/tmp/guest.c";
    char* const compiler_args[] = {tcc, library, include, link, output, output_path, source_path, nullptr};
    const auto compiled = wait_program(tcc, compiler_args);
    if (compiled) {
        return compiled;
    }
    char program_path[] = "/tmp/guest-out";
    char* const program_args[] = {program_path, nullptr};
    const auto executed = wait_program(MINIOS_LAB_COMPILE_OUTPUT_PATH, program_args);
    if (executed) {
        return executed;
    }
    const auto sent = write(STDOUT_FILENO, MINIOS_LAB_COMPILE_OK_LINE, strlen(MINIOS_LAB_COMPILE_OK_LINE));
    return sent == static_cast<ssize_t>(strlen(MINIOS_LAB_COMPILE_OK_LINE)) ? 0 : 4;
}
}  // namespace compile_tests
