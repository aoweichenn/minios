#include <stdint.h>
#include <stdio.h>
#include <sys/mman.h>
#include <unistd.h>

int main(void) {
    if (sysconf(_SC_PAGESIZE) != 4096) return 3;
    volatile uint64_t *buf = mmap(NULL, 8192, PROT_READ | PROT_WRITE,
                                  MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (buf == MAP_FAILED) return 1;
    printf("pid=%ld first=%p second=%p\n", (long)getpid(),
           (void *)buf, (void *)(buf + 512));
    fflush(stdout);
    if (getchar() == EOF) return 4;
    buf[0]   = 0xAABBCCDDEEFF0011ULL;
    buf[512] = 0x1122334455667788ULL;
    return (buf[512] == 0x1122334455667788ULL) ? 0 : 2;
}
