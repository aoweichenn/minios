#include <drivers/virtio_blk.hpp>
#include <fs/journal.hpp>
#include <fs/output.hpp>
#include <fs/vfs.hpp>
#include <lib/kprintf.hpp>
#include <lib/panic.hpp>
#include <lib/string.hpp>
#include <mm/page.hpp>
#include <shell/shell.hpp>
#include <tests/boot.hpp>

namespace tests {
using namespace ::fs;
using enum abi::PublishResult;
using namespace ::shell;

namespace {
constexpr char MINIOS_SHELL_TEST_COPY_SRC[] = "/mnt/copy_source";
constexpr char MINIOS_SHELL_TEST_COPY_DST[] = "/tmp/copy_target";
constexpr char MINIOS_SHELL_TEST_COPY_DATA[] = "preserved";

void check_old_target(const char* path) {
    auto* const file = fs::open(path);
    KASSERT(file, "复制失败后丢失原目标");
    char bytes[sizeof(MINIOS_SHELL_TEST_COPY_DATA)]{};
    const auto count = fs::read(file, bytes, sizeof(bytes));
    fs::close(file);
    KASSERT(count == static_cast<isize>(strlen(MINIOS_SHELL_TEST_COPY_DATA)), "复制失败改变了目标长度");
    KASSERT(strcmp(bytes, MINIOS_SHELL_TEST_COPY_DATA) == 0, "复制失败破坏了目标内容");
}

void run_fixture(const char* line) {
    const auto running = exec_line(line);
    KASSERT(running, "测试命令意外退出 Shell");
}

constexpr char MINIOS_SHELL_TEST_DISK_PATH[] = "/mnt/copy_target";
constexpr char MINIOS_SHELL_TEST_LARGE_PATH[] = "/tmp/copy_large";
constexpr u8 MINIOS_SHELL_TEST_TAIL_BYTE = 0x71;

void test_shell_paths() {
    run_fixture("write /tmp/path-probe preserved");
    run_fixture("rm /tmp/path-probe/");
    check_old_target("/tmp/path-probe");
    run_fixture("rm /tmp/path-probe/.");
    check_old_target("/tmp/path-probe");
    run_fixture("rm /tmp/missing/../path-probe");
    check_old_target("/tmp/path-probe");
    run_fixture("mv /tmp/path-probe /tmp/not-directory/");
    check_old_target("/tmp/path-probe");
    const auto unexpected = path_lookup("/tmp/not-directory");
    KASSERT(!unexpected, "mv created regular file with trailing slash");
    run_fixture("cd /tmp/./../tmp; cd missing/..; cp ./path-probe ../tmp/path-copy; cd /");
    check_old_target("/tmp/path-copy");
    run_fixture("rm /tmp/path-copy /tmp/path-probe");
}

void test_shell_diagnostics() {
    run_fixture("write /tmp/held preserved");
    run_fixture("cp /tmp/missing /tmp/ignored > /tmp/held");
    check_old_target("/tmp/held");
    run_fixture("rm /tmp/missing >> /tmp/held");
    check_old_target("/tmp/held");
    run_fixture("fsync /tmp/missing > /tmp/held");
    check_old_target("/tmp/held");
    run_fixture("touch /tmp/held/child >> /tmp/absent");
    run_fixture("mkdir /tmp/held/child > /tmp/absent");
    const auto unexpected = path_lookup("/tmp/absent");
    KASSERT(!unexpected, "failed commands published a new output");
    run_fixture("rm /tmp/held");
}

void test_shell_aliases() {
    run_fixture("write /overlay/move-alias preserved");
    run_fixture("mv /overlay/move-alias /upper/move-alias");
    run_fixture("mv /upper/move-alias /overlay/move-alias");
    check_old_target("/overlay/move-alias");
    check_old_target("/upper/move-alias");
    run_fixture("mv /overlay/move-alias /tmp/move-x > /upper/move-alias");
    check_old_target("/overlay/move-alias");
    run_fixture("mv /overlay/move-alias /tmp/move-x > /tmp/./move-x");
    check_old_target("/overlay/move-alias");
    const auto unexpected = path_lookup("/tmp/move-x");
    KASSERT(!unexpected, "conflicting move created a target");
    run_fixture("cp /overlay/move-alias /overlay/prospective >> /upper/prospective");
    const auto upper = path_lookup("/upper/prospective");
    KASSERT(!upper, "missing overlay/upper alias was not detected");
    run_fixture("mv /overlay/move-alias /tmp/move-x > /tmp/separate");
    check_old_target("/tmp/move-x");
    const auto moved = path_lookup("/overlay/move-alias");
    KASSERT(!moved, "independent redirection blocked move");
    const auto linked = fs::link("/tmp/move-x", "/tmp/linked-x");
    KASSERT(linked, "hardlink fixture");
    run_fixture("write /tmp/move-x lost > /tmp/linked-x");
    check_old_target("/tmp/linked-x");
    run_fixture("cat /tmp/move-x > /tmp/move-x");
    check_old_target("/tmp/move-x");
    run_fixture("rm /tmp/move-x /tmp/linked-x /tmp/separate");
}

void write_two_pages(const char* path) {
    auto* const file = fs::open(path, MINIOS_FS_OPEN_RDWR_MODE | MINIOS_FS_OPEN_CREATE_MASK);
    KASSERT(file, "未创建跨页复制源");
    file->offset = mm::MINIOS_MM_PAGE_SIZE_BYTES;
    const auto written = fs::write(file, &MINIOS_SHELL_TEST_TAIL_BYTE, 1);
    KASSERT(written == 1, "跨页复制源写入失败");
    const auto synced = fs::fsync(file);
    KASSERT(synced, "跨页复制源同步失败");
    const auto dropped = fs::page_cache::invalidate_inode(file->inode);
    KASSERT(dropped, "expected cold cache");
    fs::close(file);
}

constexpr u32 MINIOS_SHELL_TEST_COPY_WRITE_LIMIT = 48;

// 遍历一次新建复制从数据写入到日志清空的每个断点。故障持续到复制返回，
// 不能依赖另一次 unlink 才保证不留下空文件。
void test_copy_creation_failures() {
    constexpr char MINIOS_SHELL_TEST_NEW_PATH[] = "/mnt/copy_create_retry";
    auto* const source = fs::open(MINIOS_SHELL_TEST_LARGE_PATH);
    auto* const mounted = fs::open("/mnt");
    KASSERT(source && mounted, "copy creation fixtures");
    bool complete = false;
    u32 first_pending = 0;
    for (u32 nth = 1; nth <= MINIOS_SHELL_TEST_COPY_WRITE_LIMIT; ++nth) {
        drivers::virtio_blk::set_crash_after_writes(nth);
        const auto result = fs::copy_to_path(source, MINIOS_SHELL_TEST_NEW_PATH);
        const auto pending = fs::journal::pending();
        drivers::virtio_blk::clear_crash_injection();
        KASSERT((result == MINIOS_ABI_FILE_SYNC_PENDING) == pending, "copy lost checkpoint status");
        if (pending && !first_pending) {
            first_pending = nth;
        }
        complete = result == MINIOS_ABI_FILE_PUBLISH_COMPLETE;
        const auto recovered = fs::fsync(mounted);
        KASSERT(recovered, "copy recovery");
        auto* const target = fs::open(MINIOS_SHELL_TEST_NEW_PATH);
        if (!target) {
            KASSERT(result == MINIOS_ABI_FILE_NOT_PUBLISHED, "published copy lost destination");
            continue;
        }
        KASSERT(result != MINIOS_ABI_FILE_NOT_PUBLISHED, "durable copy reported as aborted");
        KASSERT(target->inode->size == source->inode->size, "copy published an incomplete new file");
        target->offset = mm::MINIOS_MM_PAGE_SIZE_BYTES;
        u8 byte = 0;
        const auto read_back = fs::read(target, &byte, 1);
        KASSERT(read_back == 1 && byte == MINIOS_SHELL_TEST_TAIL_BYTE, "copy published stale data");
        fs::close(target);
        const auto removed = fs::unlink(MINIOS_SHELL_TEST_NEW_PATH);
        KASSERT(removed, "copy fixture cleanup");
        if (complete) {
            break;
        }
    }
    KASSERT(complete && first_pending, "missing new copy checkpoint coverage");
    drivers::virtio_blk::set_crash_after_writes(first_pending);
    run_fixture("mv /tmp/copy_large /mnt/copy_create_retry");
    const auto pending = fs::journal::pending();
    drivers::virtio_blk::clear_crash_injection();
    KASSERT(pending, "move missed pending checkpoint");
    const auto synced = fs::fsync(mounted);
    KASSERT(synced, "move recovery");
    auto* const retained = fs::open(MINIOS_SHELL_TEST_LARGE_PATH);
    KASSERT(retained, "pending move removed source");
    fs::close(retained);
    const auto removed = fs::unlink(MINIOS_SHELL_TEST_NEW_PATH);
    KASSERT(removed, "pending move cleanup");
    fs::close(mounted);
    fs::close(source);
}

// 追加到旧目标。提交前所有断点都必须保留原内容，提交后只能重试同步。
void test_append_checkpoint() {
    constexpr char MINIOS_SHELL_TEST_APPEND_PATH[] = "/mnt/append_retry";
    constexpr char MINIOS_SHELL_TEST_APPEND_EXPECTED[] = "preserved!";
    run_fixture("write /mnt/append_retry preserved");
    for (u32 nth = 1; nth <= MINIOS_SHELL_TEST_COPY_WRITE_LIMIT; ++nth) {
        const auto started = fs::output::begin();
        KASSERT(started, "begin append");
        const auto written = fs::output::write("!", 1);
        KASSERT(written, "capture append");
        drivers::virtio_blk::set_crash_after_writes(nth);
        const auto result = fs::output::finish(MINIOS_SHELL_TEST_APPEND_PATH, true);
        const auto pending = fs::journal::pending();
        drivers::virtio_blk::clear_crash_injection();
        if (!pending) {
            KASSERT(result == MINIOS_ABI_FILE_NOT_PUBLISHED, "missed append checkpoint");
            check_old_target(MINIOS_SHELL_TEST_APPEND_PATH);
            continue;
        }
        KASSERT(result == MINIOS_ABI_FILE_SYNC_PENDING, "append lost checkpoint status");
        run_fixture("fsync /mnt/append_retry");
        KASSERT(!fs::journal::pending(), "sync did not complete checkpoint");
        auto* const file = fs::open(MINIOS_SHELL_TEST_APPEND_PATH);
        KASSERT(file, "pending append lost its target");
        const auto dropped = fs::page_cache::invalidate_inode(file->inode);
        KASSERT(dropped, "expected cold cache");
        char bytes[sizeof(MINIOS_SHELL_TEST_APPEND_EXPECTED)]{};
        const auto count = fs::read(file, bytes, sizeof(bytes));
        fs::close(file);
        KASSERT(count == static_cast<isize>(strlen(MINIOS_SHELL_TEST_APPEND_EXPECTED)), "append size mismatch");
        KASSERT(strcmp(bytes, MINIOS_SHELL_TEST_APPEND_EXPECTED) == 0, "pending append was not applied exactly once");
        const auto removed = fs::unlink(MINIOS_SHELL_TEST_APPEND_PATH);
        KASSERT(removed, "append fixture cleanup");
        return;
    }
    KASSERT(false, "append never reached checkpoint");
}

void test_copy_write_failure() {
    write_two_pages(MINIOS_SHELL_TEST_LARGE_PATH);
    test_copy_creation_failures();
    test_append_checkpoint();
    lib::kprintf("[storage] pending copy + move + append sync: PASS\n");
    // 前两次写请求分别写新数据页，第三次开始写 WAL。三个位置都尚未提交。
    constexpr u32 MINIOS_SHELL_TEST_FIRST_LOG_WRITE = 3;
    for (u32 nth = 1; nth <= MINIOS_SHELL_TEST_FIRST_LOG_WRITE; ++nth) {
        MiniFsStats before{};
        const auto loaded = get_minifs_stats(before);
        KASSERT(loaded, "无法获取复制前统计");
        drivers::virtio_blk::set_crash_after_writes(nth);
        run_fixture("cp /tmp/copy_large /mnt/copy_target");
        drivers::virtio_blk::clear_crash_injection();
        auto* const file = fs::open(MINIOS_SHELL_TEST_DISK_PATH);
        KASSERT(file, "旧目标丢失");
        const auto dropped = fs::page_cache::invalidate_inode(file->inode);
        KASSERT(dropped, "expected cold cache");
        fs::close(file);
        check_old_target(MINIOS_SHELL_TEST_DISK_PATH);
        MiniFsStats after{};
        const auto checked = get_minifs_stats(after);
        KASSERT(checked, "无法获取复制后统计");
        KASSERT(before.free_blocks == after.free_blocks, "复制失败后遗留新块");
    }
    run_fixture("cp /tmp/copy_large /mnt/copy_target");
    auto* const copied = fs::open(MINIOS_SHELL_TEST_DISK_PATH);
    KASSERT(copied, "跨页重试失败");
    const auto dropped = fs::page_cache::invalidate_inode(copied->inode);
    KASSERT(dropped, "expected cold cache");
    KASSERT(copied->inode->size == mm::MINIOS_MM_PAGE_SIZE_BYTES + 1, "跨页复制目标长度错误");
    copied->offset = mm::MINIOS_MM_PAGE_SIZE_BYTES;
    u8 value{};
    const auto bytes = fs::read(copied, &value, 1);
    fs::close(copied);
    KASSERT(bytes == 1 && value == MINIOS_SHELL_TEST_TAIL_BYTE, "跨页复制丢失尾字节");
    run_fixture("rm /tmp/copy_large");
}

void test_copy_errors() {
    run_fixture("write /mnt/copy_source replacement");
    run_fixture("write /tmp/copy_target preserved");
    run_fixture("write /mnt/copy_target preserved");
    write_two_pages(MINIOS_SHELL_TEST_COPY_SRC);
    // 成功读取首页 inode 和数据，读取第二页的 inode 时失败。
    constexpr u32 MINIOS_SHELL_TEST_SECOND_PAGE_READ = 3;
    drivers::virtio_blk::fail_read_once(MINIOS_SHELL_TEST_SECOND_PAGE_READ);
    run_fixture("mv /mnt/copy_source /tmp/copy_target");
    drivers::virtio_blk::fail_read_once(0);
    check_old_target(MINIOS_SHELL_TEST_COPY_DST);
    auto* const retained = fs::open(MINIOS_SHELL_TEST_COPY_SRC);
    KASSERT(retained, "移动失败却删除了源文件");
    retained->offset = 1;
    drivers::virtio_blk::fail_read_once(1);
    const auto saved = fs::copy_to_path(retained, MINIOS_SHELL_TEST_COPY_DST);
    drivers::virtio_blk::fail_read_once(0);
    KASSERT(saved == MINIOS_ABI_FILE_NOT_PUBLISHED && retained->offset == 1, "复制失败不能改变源偏移");
    fs::close(retained);
    drivers::virtio_blk::fail_read_once(1);
    run_fixture("cp /mnt/copy_source /tmp/new_failed_copy");
    drivers::virtio_blk::fail_read_once(0);
    const auto temporary = fs::path_lookup("/tmp/new_failed_copy");
    KASSERT(!temporary, "复制失败遗留空文件");
    drivers::virtio_blk::fail_read_once(1);
    run_fixture("cp /mnt/copy_source /cow/new_failed_copy");
    drivers::virtio_blk::fail_read_once(0);
    const auto cow = fs::path_lookup("/cow/new_failed_copy");
    KASSERT(!cow, "复制失败遗留 CowFS 空文件");
    test_copy_write_failure();
    const auto linked = fs::link(MINIOS_SHELL_TEST_COPY_DST, "/tmp/copy_alias");
    KASSERT(linked, "创建复制别名失败");
    run_fixture("mv /tmp/copy_target /tmp/copy_alias");
    check_old_target(MINIOS_SHELL_TEST_COPY_DST);
    run_fixture("cp /tmp/copy_target /overlay/copy_test");
    check_old_target("/overlay/copy_test");
    run_fixture("rm /overlay/copy_test");
    run_fixture("cp /tmp/copy_target /cow/copy_test");
    check_old_target("/cow/copy_test");
    run_fixture("rm /tmp/copy_alias /tmp/copy_target /mnt/copy_source /mnt/copy_target");
    lib::kprintf("[storage] copy rollback and retry: PASS\n");
}
}  // namespace

void check_shell() {
    test_copy_errors();
    run_fixture("write /tmp/redirect_in short");
    run_fixture("cat /tmp/redirect_in > /tmp/redirect_in");
    run_fixture("cat /tmp/redirect_in >> /tmp/redirect_in");
    run_fixture("cat /tmp/missing_input > /tmp/redirect_in");
    auto* const check = fs::open("/tmp/redirect_in");
    KASSERT(check, "redirect removed target");
    char data[32]{};
    const auto bytes = fs::read(check, data, sizeof(data));
    fs::close(check);
    KASSERT(bytes == 10 && strcmp(data, "shortshort") == 0, "redirect damaged target or added newline");
    run_fixture("ls /tmp/redirect_in > /tmp/redirect_ls");
    auto* const listing = fs::open("/tmp/redirect_ls");
    KASSERT(listing, "ls did not redirect");
    const auto listed = fs::read(listing, data, sizeof(data));
    fs::close(listing);
    KASSERT(listed > 0, "ls regular file missing");
    run_fixture("rm /tmp/redirect_ls /tmp/redirect_in");
    lib::kprintf("\n[phase9] Running Shell command dispatch self-test:\n");
    run_fixture("mounts");
    run_fixture("free");
    run_fixture("df");
    run_fixture("ps");
    test_shell_paths();
    test_shell_diagnostics();
    test_shell_aliases();
    lib::kprintf("[phase9] path components, alias guards and diagnostic isolation: PASS\n");
    run_fixture("write /tmp/sh_test.txt minios-shell-ok");
    run_fixture("cat /tmp/sh_test.txt");
    run_fixture(
        "cd /tmp; pwd; echo \"hello redirect\" > redir.txt; cat "
        "redir.txt; rm redir.txt; cd /");
    run_fixture("bpf");

    run_fixture("mkdir /tmp/sh_guard_dir");
    run_fixture("write /tmp/sh_guard_dir/child guard-child");
    run_fixture("rm /tmp/sh_guard_dir");
    const auto kept_child = fs::path_lookup("/tmp/sh_guard_dir/child");
    KASSERT(kept_child, "shell rm removed child");
    run_fixture("mv /tmp/sh_guard_dir /tmp/sh_guard_file");
    const auto kept_source = fs::path_lookup("/tmp/sh_guard_dir/child");
    KASSERT(kept_source, "shell mv removed source directory");
    const auto unexpected = fs::path_lookup("/tmp/sh_guard_file");
    KASSERT(!unexpected, "shell mv created file from directory");
    run_fixture("write /tmp/sh_guard_dst guard-target");
    run_fixture("cp /tmp/sh_guard_dir /tmp/sh_guard_dst");
    File* guard = fs::open("/tmp/sh_guard_dst", fs::MINIOS_FS_OPEN_RDONLY_MODE);
    KASSERT(guard != nullptr, "shell guard target missing");
    constexpr char MINIOS_SHELL_TEST_TARGET_TEXT[] = "guard-target";
    constexpr usize MINIOS_SHELL_TEST_TARGET_BYTES = sizeof(MINIOS_SHELL_TEST_TARGET_TEXT) + 1;
    char guard_text[MINIOS_SHELL_TEST_TARGET_BYTES]{};
    // 末字节保留为零，确保短读或读到额外字符后仍能安全比较文本。
    const auto guard_read = fs::read(guard, guard_text, sizeof(guard_text) - 1);
    fs::close(guard);
    KASSERT(guard_read == static_cast<isize>(strlen(MINIOS_SHELL_TEST_TARGET_TEXT)), "shell guard target length");
    KASSERT(strcmp(guard_text, MINIOS_SHELL_TEST_TARGET_TEXT) == 0, "shell cp truncated target");
    run_fixture("rm /tmp/sh_guard_dir/child");
    run_fixture("rm /tmp/sh_guard_dir");
    run_fixture("rm /tmp/sh_guard_dst");
    const auto running = exec_line("poweroff");
    KASSERT(!running, "shell poweroff should return false");
    lib::kprintf(
        "[phase9] Shell commands (mounts/free/ps/write/cat/bpf/poweroff): "
        "PASS\n");
}
}  // namespace tests
