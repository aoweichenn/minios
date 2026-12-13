// Inserted after hello's entry in a temporary lesson-15 tree.
if (argc == 2) {
    using namespace user;
    char data[4]{};
    if (ustrcmp(argv[1], "reader") == 0) {
        int64_t n = read(3, data, 2);
        uprintf("[child] inherited n=%ld data=%s\n", n, data);
        exit(n == 2 && ustrcmp(data, "BC") == 0 ? 23 : 1);
    }
    const char *path = "/tmp/alphabet";
    int fd = open(path, O_RDWR | O_CREAT | O_TRUNC);
    if (fd != 3 || write(fd, "ABCDEF", 6) != 6 || close(fd) != 0)
        exit(2);
    fd = open(path);
    if (fd != 3 || read(fd, data, 1) != 1 || data[0] != 'A')
        exit(3);
    bool reopen = ustrcmp(argv[1], "reopen") == 0;
    int64_t pid = fork();
    if (pid < 0)
        exit(4);
    if (pid == 0) {
        if (reopen) {
            if (close(fd) != 0 || open(path) != 3 || read(fd, data, 1) != 1)
                exit(5);
        }
        const char *av[] = {"hello", "reader"};
        execve("/bin/hello", av, 2);
        exit(6);
    }
    int64_t code = wait(pid);
    if (read(fd, data, 2) != 2)
        exit(7);
    uprintf("[parent] mode=%s status=%ld data=%s\n", argv[1], code, data);
    close(fd);
    exit(code == 23 ? 0 : 8);
}
