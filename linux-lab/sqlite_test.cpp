#include <errno.h>
#include <fcntl.h>
#include <inttypes.h>
#include <sched.h>
#include <signal.h>
#include <stdint.h>
#include <string.h>
#include <time.h>
#include <unistd.h>

#include <sys/wait.h>

#include <sqlite3.h>

namespace {
constexpr char MINIOS_LAB_SQLITE_DB_PATH[] = "/tmp/abi/sqlite-rv64.db";
constexpr char MINIOS_LAB_SQLITE_LOCK_PATH[] = "/tmp/abi/sqlite-lock";
constexpr char MINIOS_LAB_SQLITE_WAL_SUFFIX[] = "-wal";
constexpr char MINIOS_LAB_SQLITE_SHM_SUFFIX[] = "-shm";
constexpr char MINIOS_LAB_SQLITE_FAULT_DB_PATH[] = "/mnt/sqlite-fault.db";
constexpr char MINIOS_LAB_SQLITE_FAULT_WAL_PATH[] = "/mnt/sqlite-fault.db-wal";
constexpr char MINIOS_LAB_SQLITE_FAULT_SHM_PATH[] = "/mnt/sqlite-fault.db-shm";
constexpr int32_t MINIOS_LAB_SQLITE_LOCK_START = 10;
constexpr int32_t MINIOS_LAB_SQLITE_LOCK_LENGTH = 10;
constexpr int32_t MINIOS_LAB_SQLITE_WRITER_COUNT = 3;
constexpr int32_t MINIOS_LAB_SQLITE_ROWS_PER_WRITER = 8;
constexpr int32_t MINIOS_LAB_SQLITE_TOTAL_ROWS = MINIOS_LAB_SQLITE_WRITER_COUNT * MINIOS_LAB_SQLITE_ROWS_PER_WRITER;
constexpr int32_t MINIOS_LAB_SQLITE_STRESS_ROUNDS = 8192;
constexpr int32_t MINIOS_LAB_SQLITE_STRESS_CHECKPOINT_INTERVAL = 32;
constexpr int32_t MINIOS_LAB_SQLITE_STRESS_COMMITS_PER_ROUND = 2;
constexpr int32_t MINIOS_LAB_SQLITE_STRESS_FINAL_VALUE =
    MINIOS_LAB_SQLITE_STRESS_ROUNDS * MINIOS_LAB_SQLITE_STRESS_COMMITS_PER_ROUND;
constexpr size_t MINIOS_LAB_SQLITE_STRESS_PIPE_ENDS = 2;
constexpr int32_t MINIOS_LAB_SQLITE_STRESS_ARGUMENT_COUNT = 2;
constexpr size_t MINIOS_LAB_SQLITE_STRESS_REPORT_BYTES = 96;
constexpr uint64_t MINIOS_LAB_SQLITE_STRESS_US_PER_SECOND = 1000000;
constexpr uint64_t MINIOS_LAB_SQLITE_STRESS_NS_PER_US = 1000;
constexpr char MINIOS_LAB_SQLITE_STRESS_BEGIN_SQL[] = "BEGIN IMMEDIATE;";
constexpr char MINIOS_LAB_SQLITE_STRESS_UPDATE_SQL[] = "UPDATE kv SET v=v+1 WHERE k=1;";
constexpr char MINIOS_LAB_SQLITE_STRESS_COMMIT_SQL[] = "COMMIT;";
constexpr int32_t MINIOS_LAB_SQLITE_FAIR_COMMITS = 8192;
constexpr int32_t MINIOS_LAB_SQLITE_FAIR_FIRST_KEY = 2;
constexpr size_t MINIOS_LAB_SQLITE_FAIR_TEXT_BYTES = 160;
constexpr int32_t MINIOS_LAB_SQLITE_FAIR_UPDATED_ROWS = 2;
constexpr int32_t MINIOS_LAB_SQLITE_FAIR_CHECKPOINT_PAGES = 64;
constexpr int32_t MINIOS_LAB_SQLITE_RETRY_LIMIT = 200000;
static_assert(MINIOS_LAB_SQLITE_STRESS_ROUNDS % MINIOS_LAB_SQLITE_STRESS_CHECKPOINT_INTERVAL == 0);

int32_t report(const char* line) {
    const auto size = strlen(line);
    const auto n = write(STDOUT_FILENO, line, size);
    return n == static_cast<ssize_t>(size) ? 0 : 99;
}

void build_path(char* out, const char* base, const char* suffix) {
    const auto base_length = strlen(base);
    const auto suffix_length = strlen(suffix);
    memcpy(out, base, base_length);
    memcpy(out + base_length, suffix, suffix_length + 1);
}

bool exec_sql(sqlite3* db, const char* sql) {
    char* error = nullptr;
    if (sqlite3_exec(db, sql, nullptr, nullptr, &error) != SQLITE_OK) {
        if (error) {
            sqlite3_free(error);
        }
        return false;
    }
    return true;
}

int32_t exec_sql_retry(sqlite3* db, const char* sql, uint64_t* retries = nullptr) {
    int32_t result = SQLITE_BUSY;
    for (int32_t attempt = 0; attempt < MINIOS_LAB_SQLITE_RETRY_LIMIT; ++attempt) {
        char* error = nullptr;
        result = sqlite3_exec(db, sql, nullptr, nullptr, &error);
        if (error) {
            sqlite3_free(error);
        }
        if (result != SQLITE_BUSY && result != SQLITE_LOCKED) {
            return result;
        }
        if (retries) {
            ++*retries;
        }
        sched_yield();
    }
    return result;
}

bool query_int(sqlite3* db, const char* sql, int32_t& value) {
    sqlite3_stmt* statement = nullptr;
    if (sqlite3_prepare_v2(db, sql, -1, &statement, nullptr) != SQLITE_OK) {
        return false;
    }
    const auto stepped = sqlite3_step(statement);
    if (stepped != SQLITE_ROW) {
        sqlite3_finalize(statement);
        return false;
    }
    value = sqlite3_column_int(statement, 0);
    sqlite3_finalize(statement);
    return true;
}

bool query_text(sqlite3* db, const char* sql, const char* expected) {
    sqlite3_stmt* statement = nullptr;
    if (sqlite3_prepare_v2(db, sql, -1, &statement, nullptr) != SQLITE_OK) {
        return false;
    }
    const auto stepped = sqlite3_step(statement);
    if (stepped != SQLITE_ROW) {
        sqlite3_finalize(statement);
        return false;
    }
    const auto* const text = sqlite3_column_text(statement, 0);
    const auto matches = text && strcmp(reinterpret_cast<const char*>(text), expected) == 0;
    sqlite3_finalize(statement);
    return matches;
}

bool write_all(int32_t fd, const char* data, size_t length) {
    size_t done = 0;
    while (done < length) {
        const auto count = write(fd, data + done, length - done);
        if (count <= 0) {
            return false;
        }
        done += static_cast<size_t>(count);
    }
    return true;
}

bool wait_ok(int32_t child) {
    int32_t status = 0;
    if (waitpid(child, &status, 0) != child) {
        return false;
    }
    return WIFEXITED(status) && WEXITSTATUS(status) == 0;
}

int32_t check_fcntl_locks() {
    unlink(MINIOS_LAB_SQLITE_LOCK_PATH);
    const auto fd = open(MINIOS_LAB_SQLITE_LOCK_PATH, O_CREAT | O_RDWR | O_TRUNC, 0644);
    if (fd < 0) {
        return 1;
    }
    char bytes[64]{};
    if (!write_all(fd, bytes, sizeof(bytes))) {
        close(fd);
        return 2;
    }
    int32_t ready[2]{};
    int32_t gate[2]{};
    if (pipe(ready) != 0 || pipe(gate) != 0) {
        close(fd);
        return 3;
    }
    const auto child = fork();
    if (child < 0) {
        close(fd);
        return 4;
    }
    if (!child) {
        close(ready[0]);
        close(gate[1]);
        flock lock{};
        lock.l_type = F_WRLCK;
        lock.l_whence = SEEK_SET;
        lock.l_start = MINIOS_LAB_SQLITE_LOCK_START;
        lock.l_len = MINIOS_LAB_SQLITE_LOCK_LENGTH;
        if (fcntl(fd, F_SETLK, &lock) != 0) {
            _exit(1);
        }
        const char token = 'r';
        if (!write_all(ready[1], &token, 1)) {
            _exit(2);
        }
        char release = 0;
        if (read(gate[0], &release, 1) != 1) {
            _exit(3);
        }
        // 不显式解锁，进程退出时内核必须释放该记录锁。
        _exit(0);
    }
    close(ready[1]);
    close(gate[0]);
    char token = 0;
    if (read(ready[0], &token, 1) != 1 || token != 'r') {
        return 5;
    }
    flock query{};
    query.l_type = F_WRLCK;
    query.l_whence = SEEK_SET;
    query.l_start = MINIOS_LAB_SQLITE_LOCK_START + 2;
    query.l_len = 2;
    if (fcntl(fd, F_GETLK, &query) != 0) {
        return 6;
    }
    if (query.l_type != F_WRLCK || query.l_pid != child) {
        return 7;
    }
    if (query.l_whence != SEEK_SET) {
        return 8;
    }
    if (query.l_start != MINIOS_LAB_SQLITE_LOCK_START || query.l_len != MINIOS_LAB_SQLITE_LOCK_LENGTH) {
        return 8;
    }
    flock conflict{};
    conflict.l_type = F_RDLCK;
    conflict.l_whence = SEEK_SET;
    conflict.l_start = MINIOS_LAB_SQLITE_LOCK_START;
    conflict.l_len = MINIOS_LAB_SQLITE_LOCK_LENGTH;
    if (fcntl(fd, F_SETLK, &conflict) != -1) {
        return 9;
    }
    if (errno != EAGAIN && errno != EACCES) {
        return 9;
    }
    conflict.l_type = F_WRLCK;
    conflict.l_start = MINIOS_LAB_SQLITE_LOCK_START + MINIOS_LAB_SQLITE_LOCK_LENGTH;
    conflict.l_len = MINIOS_LAB_SQLITE_LOCK_LENGTH;
    if (fcntl(fd, F_SETLK, &conflict) != 0) {
        return 10;
    }
    query = {};
    query.l_type = F_WRLCK;
    query.l_whence = SEEK_SET;
    query.l_start = MINIOS_LAB_SQLITE_LOCK_START;
    query.l_len = MINIOS_LAB_SQLITE_LOCK_LENGTH;
    if (fcntl(fd, F_GETLK, &query) != 0) {
        return 11;
    }
    if (query.l_type != F_WRLCK || query.l_pid != child) {
        return 11;
    }
    const char release = 'g';
    if (!write_all(gate[1], &release, 1)) {
        return 12;
    }
    close(gate[1]);
    if (!wait_ok(child)) {
        return 13;
    }
    query = {};
    query.l_type = F_WRLCK;
    query.l_whence = SEEK_SET;
    query.l_start = MINIOS_LAB_SQLITE_LOCK_START;
    query.l_len = MINIOS_LAB_SQLITE_LOCK_LENGTH;
    if (fcntl(fd, F_GETLK, &query) != 0 || query.l_type != F_UNLCK) {
        return 14;
    }
    const auto fd2 = open(MINIOS_LAB_SQLITE_LOCK_PATH, O_RDWR);
    if (fd2 < 0) {
        return 15;
    }
    conflict = {};
    conflict.l_type = F_WRLCK;
    conflict.l_whence = SEEK_SET;
    conflict.l_start = MINIOS_LAB_SQLITE_LOCK_START + MINIOS_LAB_SQLITE_LOCK_LENGTH;
    conflict.l_len = MINIOS_LAB_SQLITE_LOCK_LENGTH;
    if (fcntl(fd, F_SETLK, &conflict) != 0) {
        return 16;
    }
    int32_t ready2[2]{};
    int32_t gate2[2]{};
    if (pipe(ready2) != 0 || pipe(gate2) != 0) {
        return 17;
    }
    const auto observer = fork();
    if (observer < 0) {
        return 18;
    }
    if (!observer) {
        close(ready2[0]);
        close(gate2[1]);
        char ready_token = 'r';
        if (!write_all(ready2[1], &ready_token, 1)) {
            _exit(1);
        }
        char gate_token = 0;
        if (read(gate2[0], &gate_token, 1) != 1) {
            _exit(2);
        }
        flock check{};
        check.l_type = F_WRLCK;
        check.l_whence = SEEK_SET;
        check.l_start = MINIOS_LAB_SQLITE_LOCK_START + MINIOS_LAB_SQLITE_LOCK_LENGTH;
        check.l_len = MINIOS_LAB_SQLITE_LOCK_LENGTH;
        if (fcntl(fd2, F_GETLK, &check) != 0) {
            _exit(3);
        }
        _exit(check.l_type == F_UNLCK ? 0 : 4);
    }
    close(ready2[1]);
    close(gate2[0]);
    char ready_token = 0;
    if (read(ready2[0], &ready_token, 1) != 1 || ready_token != 'r') {
        return 19;
    }
    if (close(fd) != 0) {
        return 20;
    }
    const char gate_token = 'g';
    if (!write_all(gate2[1], &gate_token, 1)) {
        return 21;
    }
    close(gate2[1]);
    if (!wait_ok(observer)) {
        return 22;
    }
    close(fd2);
    unlink(MINIOS_LAB_SQLITE_LOCK_PATH);
    return 0;
}

int32_t open_wal_database(sqlite3** db) {
    if (sqlite3_open(MINIOS_LAB_SQLITE_DB_PATH, db) != SQLITE_OK) {
        return 1;
    }
    if (exec_sql_retry(*db, "PRAGMA busy_timeout=0;") != SQLITE_OK) {
        return 2;
    }
    return 0;
}

int32_t check_wal_recovery() {
    char wal_path[128]{};
    char shm_path[128]{};
    build_path(wal_path, MINIOS_LAB_SQLITE_DB_PATH, MINIOS_LAB_SQLITE_WAL_SUFFIX);
    build_path(shm_path, MINIOS_LAB_SQLITE_DB_PATH, MINIOS_LAB_SQLITE_SHM_SUFFIX);
    unlink(MINIOS_LAB_SQLITE_DB_PATH);
    unlink(wal_path);
    unlink(shm_path);
    sqlite3* db = nullptr;
    if (open_wal_database(&db) != 0) {
        return 10;
    }
    if (!query_text(db, "PRAGMA journal_mode=WAL;", "wal")) {
        sqlite3_close(db);
        return 11;
    }
    if (!exec_sql(db,
                  "PRAGMA synchronous=FULL; CREATE TABLE t(id INTEGER PRIMARY KEY, name TEXT);"
                  "INSERT INTO t(name) VALUES('base');")) {
        sqlite3_close(db);
        return 12;
    }
    sqlite3_close(db);
    db = nullptr;
    const auto child = fork();
    if (child < 0) {
        return 13;
    }
    if (!child) {
        sqlite3* child_db = nullptr;
        if (open_wal_database(&child_db) != 0) {
            _exit(1);
        }
        const auto inserted = exec_sql_retry(child_db,
                                             "BEGIN IMMEDIATE;"
                                             "INSERT INTO t(name) VALUES('wal1'),('wal2');"
                                             "COMMIT;");
        if (inserted != SQLITE_OK) {
            _exit(2);
        }
        // 不调用 sqlite3_close，保留仅存在于 WAL 中的已提交事务。
        _exit(0);
    }
    if (!wait_ok(child)) {
        return 14;
    }
    if (unlink(shm_path) != 0) {
        return 15;
    }
    sqlite3* recovered = nullptr;
    if (open_wal_database(&recovered) != 0) {
        return 16;
    }
    int32_t count = 0;
    if (!query_int(recovered, "SELECT COUNT(*) FROM t;", count) || count != 3) {
        sqlite3_close(recovered);
        return 17;
    }
    if (!query_text(recovered, "PRAGMA integrity_check;", "ok")) {
        sqlite3_close(recovered);
        return 18;
    }
    sqlite3_close(recovered);
    return 0;
}

int32_t check_writer_killed() {
    char wal_path[128]{};
    char shm_path[128]{};
    build_path(wal_path, MINIOS_LAB_SQLITE_DB_PATH, MINIOS_LAB_SQLITE_WAL_SUFFIX);
    build_path(shm_path, MINIOS_LAB_SQLITE_DB_PATH, MINIOS_LAB_SQLITE_SHM_SUFFIX);
    unlink(MINIOS_LAB_SQLITE_DB_PATH);
    unlink(wal_path);
    unlink(shm_path);
    sqlite3* db = nullptr;
    if (open_wal_database(&db) != 0) {
        return 1;
    }
    if (!query_text(db, "PRAGMA journal_mode=WAL;", "wal")) {
        sqlite3_close(db);
        return 2;
    }
    if (!exec_sql(db, "CREATE TABLE t(id INTEGER PRIMARY KEY, name TEXT); INSERT INTO t(name) VALUES('base');")) {
        sqlite3_close(db);
        return 3;
    }
    sqlite3_close(db);
    int32_t ready[2]{};
    if (pipe(ready) != 0) {
        return 4;
    }
    const auto child = fork();
    if (child < 0) {
        return 5;
    }
    if (!child) {
        close(ready[0]);
        sqlite3* child_db = nullptr;
        if (open_wal_database(&child_db) != 0) {
            _exit(1);
        }
        if (exec_sql_retry(child_db, "BEGIN IMMEDIATE; INSERT INTO t(name) VALUES('uncommitted');") != SQLITE_OK) {
            _exit(2);
        }
        const char token = 'r';
        if (!write_all(ready[1], &token, 1)) {
            _exit(3);
        }
        for (;;) {
            sched_yield();
        }
    }
    close(ready[1]);
    char token = 0;
    if (read(ready[0], &token, 1) != 1 || token != 'r') {
        close(ready[0]);
        return 6;
    }
    close(ready[0]);
    if (kill(child, SIGKILL) != 0) {
        return 7;
    }
    int32_t status = 0;
    if (waitpid(child, &status, 0) != child) {
        return 8;
    }
    if (!WIFSIGNALED(status)) {
        return 8;
    }
    if (WTERMSIG(status) != SIGKILL) {
        return 8;
    }
    sqlite3* check = nullptr;
    if (open_wal_database(&check) != 0) {
        return 9;
    }
    int32_t count = 0;
    if (!query_int(check, "SELECT COUNT(*) FROM t;", count) || count != 1) {
        sqlite3_close(check);
        return 10;
    }
    if (!query_text(check, "PRAGMA integrity_check;", "ok")) {
        sqlite3_close(check);
        return 11;
    }
    if (exec_sql_retry(check, "BEGIN IMMEDIATE; INSERT INTO t(name) VALUES('recovered'); COMMIT;") != SQLITE_OK) {
        sqlite3_close(check);
        return 12;
    }
    if (!query_int(check, "SELECT COUNT(*) FROM t;", count) || count != 2) {
        sqlite3_close(check);
        return 13;
    }
    if (!query_text(check, "PRAGMA integrity_check;", "ok")) {
        sqlite3_close(check);
        return 14;
    }
    sqlite3_close(check);
    return 0;
}

int32_t writer_child(int32_t worker) {
    sqlite3* db = nullptr;
    if (open_wal_database(&db) != 0) {
        return 1;
    }
    sqlite3_stmt* insert = nullptr;
    if (sqlite3_prepare_v2(db, "INSERT INTO t(name) VALUES(?);", -1, &insert, nullptr) != SQLITE_OK) {
        sqlite3_close(db);
        return 2;
    }
    for (int32_t row = 0; row < MINIOS_LAB_SQLITE_ROWS_PER_WRITER; ++row) {
        if (exec_sql_retry(db, "BEGIN IMMEDIATE;") != SQLITE_OK) {
            sqlite3_finalize(insert);
            sqlite3_close(db);
            return 3;
        }
        char name[16]{};
        const auto worker_length = static_cast<size_t>(worker < 10 ? 1 : 2);
        if (worker_length == 1) {
            name[0] = static_cast<char>('0' + worker);
        } else {
            name[0] = static_cast<char>('0' + worker / 10);
            name[1] = static_cast<char>('0' + worker % 10);
        }
        name[worker_length] = '-';
        name[worker_length + 1] = static_cast<char>('0' + row / 10);
        name[worker_length + 2] = static_cast<char>('0' + row % 10);
        name[worker_length + 3] = '\0';
        sqlite3_reset(insert);
        sqlite3_clear_bindings(insert);
        if (sqlite3_bind_text(insert, 1, name, -1, SQLITE_TRANSIENT) != SQLITE_OK) {
            sqlite3_finalize(insert);
            sqlite3_close(db);
            return 4;
        }
        if (sqlite3_step(insert) != SQLITE_DONE) {
            sqlite3_finalize(insert);
            sqlite3_close(db);
            return 5;
        }
        if (exec_sql_retry(db, "COMMIT;") != SQLITE_OK) {
            sqlite3_finalize(insert);
            sqlite3_close(db);
            return 6;
        }
    }
    sqlite3_finalize(insert);
    sqlite3_close(db);
    return 0;
}

int32_t reader_child(int32_t ready_fd, int32_t done_fd) {
    sqlite3* db = nullptr;
    if (open_wal_database(&db) != 0) {
        return 1;
    }
    if (exec_sql_retry(db, "BEGIN;") != SQLITE_OK) {
        sqlite3_close(db);
        return 2;
    }
    int32_t count = 0;
    if (!query_int(db, "SELECT COUNT(*) FROM t;", count) || count != 1) {
        sqlite3_close(db);
        return 3;
    }
    const char ready = 'r';
    if (!write_all(ready_fd, &ready, 1)) {
        sqlite3_close(db);
        return 4;
    }
    char done = 0;
    if (read(done_fd, &done, 1) != 1 || done != 'd') {
        sqlite3_close(db);
        return 5;
    }
    int32_t snapshot_count = 0;
    if (!query_int(db, "SELECT COUNT(*) FROM t;", snapshot_count) || snapshot_count != 1) {
        sqlite3_close(db);
        return 6;
    }
    if (exec_sql_retry(db, "COMMIT;") != SQLITE_OK) {
        sqlite3_close(db);
        return 7;
    }
    if (!query_int(db, "SELECT COUNT(*) FROM t;", count) || count != MINIOS_LAB_SQLITE_TOTAL_ROWS + 1) {
        sqlite3_close(db);
        return 8;
    }
    if (!query_text(db, "PRAGMA integrity_check;", "ok")) {
        sqlite3_close(db);
        return 9;
    }
    sqlite3_close(db);
    return 0;
}

int32_t check_wal_writers() {
    char wal_path[128]{};
    char shm_path[128]{};
    build_path(wal_path, MINIOS_LAB_SQLITE_DB_PATH, MINIOS_LAB_SQLITE_WAL_SUFFIX);
    build_path(shm_path, MINIOS_LAB_SQLITE_DB_PATH, MINIOS_LAB_SQLITE_SHM_SUFFIX);
    unlink(MINIOS_LAB_SQLITE_DB_PATH);
    unlink(wal_path);
    unlink(shm_path);
    sqlite3* db = nullptr;
    if (open_wal_database(&db) != 0) {
        return 20;
    }
    if (!query_text(db, "PRAGMA journal_mode=WAL;", "wal")) {
        sqlite3_close(db);
        return 20;
    }
    if (!exec_sql(db, "CREATE TABLE t(id INTEGER PRIMARY KEY, name TEXT); INSERT INTO t(name) VALUES('base');")) {
        sqlite3_close(db);
        return 21;
    }
    sqlite3_close(db);
    int32_t gate[2]{};
    int32_t reader_ready[2]{};
    int32_t reader_done[2]{};
    if (pipe(gate) != 0) {
        return 22;
    }
    if (pipe(reader_ready) != 0) {
        return 22;
    }
    if (pipe(reader_done) != 0) {
        return 22;
    }
    const auto reader = fork();
    if (reader < 0) {
        return 22;
    }
    if (!reader) {
        close(gate[0]);
        close(gate[1]);
        close(reader_ready[0]);
        close(reader_done[1]);
        const auto code = reader_child(reader_ready[1], reader_done[0]);
        close(reader_ready[1]);
        close(reader_done[0]);
        _exit(code);
    }
    close(reader_ready[1]);
    close(reader_done[0]);
    int32_t workers[MINIOS_LAB_SQLITE_WRITER_COUNT]{};
    for (int32_t i = 0; i < MINIOS_LAB_SQLITE_WRITER_COUNT; ++i) {
        workers[i] = fork();
        if (workers[i] < 0) {
            return 23;
        }
        if (!workers[i]) {
            close(gate[1]);
            char token = 0;
            if (read(gate[0], &token, 1) != 1) {
                _exit(3);
            }
            _exit(writer_child(i));
        }
    }
    close(gate[0]);
    char ready = 0;
    if (read(reader_ready[0], &ready, 1) != 1 || ready != 'r') {
        return 24;
    }
    close(reader_ready[0]);
    char release[MINIOS_LAB_SQLITE_WRITER_COUNT]{};
    for (auto& token : release) {
        token = 'g';
    }
    if (!write_all(gate[1], release, sizeof(release))) {
        return 24;
    }
    close(gate[1]);
    for (const auto worker : workers) {
        if (!wait_ok(worker)) {
            return 32;
        }
    }
    const char done = 'd';
    if (!write_all(reader_done[1], &done, 1)) {
        return 33;
    }
    close(reader_done[1]);
    if (!wait_ok(reader)) {
        return 34;
    }
    sqlite3* check = nullptr;
    if (open_wal_database(&check) != 0) {
        return 26;
    }
    int32_t count = 0;
    if (!query_int(check, "SELECT COUNT(*) FROM t;", count) || count != MINIOS_LAB_SQLITE_TOTAL_ROWS + 1) {
        sqlite3_close(check);
        return 27;
    }
    if (!query_text(check, "PRAGMA integrity_check;", "ok")) {
        sqlite3_close(check);
        return 28;
    }
    if (exec_sql_retry(check, "PRAGMA wal_checkpoint(TRUNCATE);") != SQLITE_OK) {
        sqlite3_close(check);
        return 29;
    }
    if (!query_int(check, "SELECT COUNT(*) FROM t;", count) || count != MINIOS_LAB_SQLITE_TOTAL_ROWS + 1) {
        sqlite3_close(check);
        return 30;
    }
    if (!query_text(check, "PRAGMA integrity_check;", "ok")) {
        sqlite3_close(check);
        return 31;
    }
    sqlite3_close(check);
    return 0;
}
int32_t parse_fault_int(const char* text, int32_t& value) {
    if (!text || !text[0]) {
        return 1;
    }
    bool negative = false;
    size_t index = 0;
    if (text[0] == '-') {
        negative = true;
        index = 1;
    }
    if (!text[index]) {
        return 1;
    }
    int64_t parsed = 0;
    for (; text[index]; ++index) {
        if (text[index] < '0' || text[index] > '9') {
            return 1;
        }
        parsed = parsed * 10 + (text[index] - '0');
        if (parsed > 1000000) {
            return 1;
        }
    }
    value = static_cast<int32_t>(negative ? -parsed : parsed);
    return 0;
}

void format_fault_sql(char* sql, size_t capacity, const char* prefix, int32_t value, const char* suffix) {
    size_t used = 0;
    const auto append = [&](const char* text) {
        while (*text && used + 1 < capacity) {
            sql[used++] = *text++;
        }
    };
    append(prefix);
    char digits[16]{};
    size_t count = 0;
    const auto negative = value < 0;
    auto magnitude = negative ? -value : value;
    do {
        digits[count++] = static_cast<char>('0' + magnitude % 10);
        magnitude /= 10;
    } while (magnitude && count < sizeof(digits));
    if (negative && used + 1 < capacity) {
        sql[used++] = '-';
    }
    while (count && used + 1 < capacity) {
        sql[used++] = digits[--count];
    }
    append(suffix);
    sql[used] = '\0';
}

void report_fault_sqlite_error(const char* stage, sqlite3* db) {
    (void)write(STDOUT_FILENO, "[sqlite-fault] ", 15);
    (void)write(STDOUT_FILENO, stage, strlen(stage));
    (void)write(STDOUT_FILENO, ": ", 2);
    const auto* const message = db ? sqlite3_errmsg(db) : "no-db";
    (void)write(STDOUT_FILENO, message, strlen(message));
    (void)write(STDOUT_FILENO, "\n", 1);
}

int32_t fault_init_database() {
    unlink(MINIOS_LAB_SQLITE_FAULT_DB_PATH);
    unlink(MINIOS_LAB_SQLITE_FAULT_WAL_PATH);
    unlink(MINIOS_LAB_SQLITE_FAULT_SHM_PATH);
    sqlite3* db = nullptr;
    if (sqlite3_open(MINIOS_LAB_SQLITE_FAULT_DB_PATH, &db) != SQLITE_OK) {
        report_fault_sqlite_error("open", db);
        return 1;
    }
    if (!exec_sql(db, "PRAGMA busy_timeout=0;")) {
        report_fault_sqlite_error("busy_timeout", db);
        sqlite3_close(db);
        return 2;
    }
    if (!query_text(db, "PRAGMA journal_mode=WAL;", "wal")) {
        report_fault_sqlite_error("wal", db);
        sqlite3_close(db);
        return 3;
    }
    if (!exec_sql(db,
                  "PRAGMA synchronous=FULL; CREATE TABLE kv(k INTEGER PRIMARY KEY, v INTEGER NOT NULL);"
                  "INSERT INTO kv(k, v) VALUES(1, 0); PRAGMA wal_checkpoint(TRUNCATE);")) {
        report_fault_sqlite_error("schema", db);
        sqlite3_close(db);
        return 4;
    }
    sqlite3_close(db);
    return 0;
}

int32_t fault_commit(int32_t value) {
    sqlite3* db = nullptr;
    if (sqlite3_open(MINIOS_LAB_SQLITE_FAULT_DB_PATH, &db) != SQLITE_OK) {
        return 10;
    }
    if (!exec_sql(db, "PRAGMA busy_timeout=0; PRAGMA synchronous=FULL;")) {
        sqlite3_close(db);
        return 11;
    }
    char sql[160]{};
    format_fault_sql(sql, sizeof(sql), "BEGIN IMMEDIATE; INSERT OR REPLACE INTO kv(k, v) VALUES(1, ", value,
                     "); COMMIT;");
    const auto result = exec_sql(db, sql);
    char line[96]{};
    size_t used = 0;
    const auto append = [&](const char* text) {
        while (*text && used + 1 < sizeof(line)) {
            line[used++] = *text++;
        }
    };
    append("[sqlite-fault] commit result=");
    append(result ? "ok\n" : "error\n");
    (void)write(STDOUT_FILENO, line, used);
    if (!result) {
        _exit(12);
    }
    _exit(0);
}

int32_t verify_database(int32_t max_value, int32_t expected_value, const char* prefix) {
    sqlite3* db = nullptr;
    if (sqlite3_open(MINIOS_LAB_SQLITE_FAULT_DB_PATH, &db) != SQLITE_OK) {
        return 20;
    }
    if (!exec_sql(db, "PRAGMA busy_timeout=0;")) {
        sqlite3_close(db);
        return 21;
    }
    if (!query_text(db, "PRAGMA integrity_check;", "ok")) {
        sqlite3_close(db);
        return 22;
    }
    int32_t value = -1;
    if (!query_int(db, "SELECT v FROM kv WHERE k=1;", value)) {
        sqlite3_close(db);
        return 23;
    }
    if (value > max_value) {
        sqlite3_close(db);
        return 24;
    }
    if (expected_value >= 0 && value != expected_value) {
        sqlite3_close(db);
        return 25;
    }
    char line[96]{};
    size_t used = 0;
    const auto append = [&](const char* text) {
        while (*text && used + 1 < sizeof(line)) {
            line[used++] = *text++;
        }
    };
    append(prefix);
    char digits[16]{};
    size_t count = 0;
    auto magnitude = value;
    do {
        digits[count++] = static_cast<char>('0' + magnitude % 10);
        magnitude /= 10;
    } while (magnitude && count < sizeof(digits));
    while (count && used + 1 < sizeof(line)) {
        line[used++] = digits[--count];
    }
    append(" ok\n");
    (void)write(STDOUT_FILENO, line, used);
    sqlite3_close(db);
    return 0;
}

// Each process opens its own connection after fork. Closing the pipes on an
// error releases a peer waiting at either end of the transaction handshake.
struct StressConnection {
    sqlite3* db = nullptr;
    StressConnection() = default;
    StressConnection(const StressConnection&) = delete;
    StressConnection& operator=(const StressConnection&) = delete;
    ~StressConnection() {
        if (this->db) {
            sqlite3_close(this->db);
        }
    }

    bool open() {
        if (sqlite3_open(MINIOS_LAB_SQLITE_FAULT_DB_PATH, &this->db) != SQLITE_OK) {
            return false;
        }
        if (!exec_sql(this->db, "PRAGMA busy_timeout=0; PRAGMA synchronous=FULL; PRAGMA wal_autocheckpoint=0;")) {
            return false;
        }
        return query_text(this->db, "PRAGMA journal_mode;", "wal");
    }

    bool matches(int32_t expected) const {
        int32_t observed = 0;
        return query_int(this->db, "SELECT v FROM kv WHERE k=1;", observed) && observed == expected;
    }
};

bool stress_expect(int32_t fd, char expected) {
    char token = 0;
    return read(fd, &token, 1) == 1 && token == expected;
}

bool stress_time_us(uint64_t& result) {
    timespec now{};
    if (clock_gettime(CLOCK_MONOTONIC, &now) != 0) {
        return false;
    }
    result = static_cast<uint64_t>(now.tv_sec) * MINIOS_LAB_SQLITE_STRESS_US_PER_SECOND +
             static_cast<uint64_t>(now.tv_nsec) / MINIOS_LAB_SQLITE_STRESS_NS_PER_US;
    return true;
}

bool stress_contender(int32_t commands, int32_t replies) {
    static uint64_t waits_us[MINIOS_LAB_SQLITE_STRESS_ROUNDS]{};
    StressConnection connection;
    if (!connection.open() || !write_all(replies, "r", 1)) {
        return false;
    }
    for (int32_t round = 0; round < MINIOS_LAB_SQLITE_STRESS_ROUNDS; ++round) {
        const auto previous = round * MINIOS_LAB_SQLITE_STRESS_COMMITS_PER_ROUND;
        if (!stress_expect(commands, 'g') || !connection.matches(previous)) {
            return false;
        }
        uint64_t start_us = 0;
        if (!stress_time_us(start_us)) {
            return false;
        }
        // The holder cannot commit until this connection observes SQLITE_BUSY.
        if (sqlite3_exec(connection.db, MINIOS_LAB_SQLITE_STRESS_BEGIN_SQL, nullptr, nullptr, nullptr) != SQLITE_BUSY) {
            return false;
        }
        if (!write_all(replies, "b", 1)) {
            return false;
        }
        if (exec_sql_retry(connection.db, MINIOS_LAB_SQLITE_STRESS_BEGIN_SQL) != SQLITE_OK) {
            return false;
        }
        uint64_t acquired_us = 0;
        if (!stress_time_us(acquired_us) || acquired_us < start_us) {
            return false;
        }
        waits_us[round] = acquired_us - start_us;
        if (!connection.matches(previous + 1) || !exec_sql(connection.db, MINIOS_LAB_SQLITE_STRESS_UPDATE_SQL)) {
            return false;
        }
        if (!exec_sql(connection.db, MINIOS_LAB_SQLITE_STRESS_COMMIT_SQL) || !write_all(replies, "c", 1)) {
            return false;
        }
    }
    if (!stress_expect(commands, 'd')) {
        return false;
    }
    // Serial output is deliberately outside every timed section.
    for (int32_t round = 0; round < MINIOS_LAB_SQLITE_STRESS_ROUNDS; ++round) {
        char line[MINIOS_LAB_SQLITE_STRESS_REPORT_BYTES]{};
        sqlite3_snprintf(sizeof(line), line, "[sqlite-stress] round=%" PRId32 " acquire_us=%" PRIu64 "\n", round,
                         waits_us[round]);
        if (!write_all(STDOUT_FILENO, line, strlen(line))) {
            return false;
        }
    }
    return true;
}

bool stress_holder(int32_t commands, int32_t replies) {
    StressConnection connection;
    if (!stress_expect(replies, 'r') || !connection.open()) {
        return false;
    }
    for (int32_t round = 1; round <= MINIOS_LAB_SQLITE_STRESS_ROUNDS; ++round) {
        if (!exec_sql(connection.db, MINIOS_LAB_SQLITE_STRESS_BEGIN_SQL) ||
            !exec_sql(connection.db, MINIOS_LAB_SQLITE_STRESS_UPDATE_SQL)) {
            return false;
        }
        if (!write_all(commands, "g", 1) || !stress_expect(replies, 'b')) {
            return false;
        }
        if (!exec_sql(connection.db, MINIOS_LAB_SQLITE_STRESS_COMMIT_SQL) || !stress_expect(replies, 'c')) {
            return false;
        }
        if (!connection.matches(round * MINIOS_LAB_SQLITE_STRESS_COMMITS_PER_ROUND)) {
            return false;
        }
        if (round % MINIOS_LAB_SQLITE_STRESS_CHECKPOINT_INTERVAL == 0) {
            int32_t pages = -1;
            int32_t copied = -1;
            const auto rc =
                sqlite3_wal_checkpoint_v2(connection.db, "main", SQLITE_CHECKPOINT_TRUNCATE, &pages, &copied);
            if (rc != SQLITE_OK) {
                return false;
            }
            if (pages != 0 || copied != 0) {
                return false;
            }
        }
    }
    return write_all(commands, "d", 1);
}

// One shared transaction budget, no per-writer quota. A gap counts commits
// made by other writers, including the initial and final runs.
struct WriterReport {
    uint64_t busy = 0;
    uint64_t max_wait_us = 0;
    int32_t commits = 0;
    int32_t max_gap = 0;
};

bool compete_for_wal(StressConnection& connection, int32_t worker, WriterReport& report) {
    char update[MINIOS_LAB_SQLITE_FAIR_TEXT_BYTES]{};
    sqlite3_snprintf(sizeof(update), update, "UPDATE kv SET v=v+1 WHERE k IN (1,%" PRId32 ");",
                     MINIOS_LAB_SQLITE_FAIR_FIRST_KEY + worker);
    int32_t last_commit = 0;
    for (;;) {
        uint64_t start_us = 0;
        uint64_t acquired_us = 0;
        if (!stress_time_us(start_us)) {
            return false;
        }
        if (exec_sql_retry(connection.db, MINIOS_LAB_SQLITE_STRESS_BEGIN_SQL, &report.busy) != SQLITE_OK) {
            return false;
        }
        if (!stress_time_us(acquired_us) || acquired_us < start_us) {
            return false;
        }
        int32_t previous = 0;
        if (!query_int(connection.db, "SELECT v FROM kv WHERE k=1;", previous)) {
            return false;
        }
        if (previous < last_commit || previous > MINIOS_LAB_SQLITE_FAIR_COMMITS) {
            return false;
        }
        const auto gap = previous - last_commit;
        if (gap > report.max_gap) {
            report.max_gap = gap;
        }
        if (previous == MINIOS_LAB_SQLITE_FAIR_COMMITS) {
            return exec_sql(connection.db, "ROLLBACK;");
        }
        const auto wait_us = acquired_us - start_us;
        if (wait_us > report.max_wait_us) {
            report.max_wait_us = wait_us;
        }
        if (!exec_sql(connection.db, update) || sqlite3_changes(connection.db) != MINIOS_LAB_SQLITE_FAIR_UPDATED_ROWS) {
            return false;
        }
        if (!exec_sql(connection.db, MINIOS_LAB_SQLITE_STRESS_COMMIT_SQL)) {
            return false;
        }
        last_commit = previous + 1;
        ++report.commits;
    }
}

bool fair_writer(int32_t worker, int32_t gate, int32_t reply) {
    WriterReport report{};
    {
        StressConnection connection;
        if (!connection.open() || !connection.matches(0)) {
            return false;
        }
        if (sqlite3_wal_autocheckpoint(connection.db, MINIOS_LAB_SQLITE_FAIR_CHECKPOINT_PAGES) != SQLITE_OK) {
            return false;
        }
        if (!write_all(reply, "r", 1) || !stress_expect(gate, 'g')) {
            return false;
        }
        if (!compete_for_wal(connection, worker, report)) {
            return false;
        }
    }
    return write(reply, &report, sizeof(report)) == static_cast<ssize_t>(sizeof(report));
}

struct WriterProcess {
    pid_t pid = -1;
    int32_t reply = -1;
    WriterReport report{};

    bool start(int32_t worker, const int32_t* gate) {
        int32_t ends[MINIOS_LAB_SQLITE_STRESS_PIPE_ENDS]{};
        if (pipe(ends) != 0) {
            return false;
        }
        this->pid = fork();
        if (!this->pid) {
            close(ends[0]);
            close(gate[1]);
            _exit(fair_writer(worker, gate[0], ends[1]) ? 0 : 1);
        }
        close(ends[1]);
        this->reply = ends[0];
        return this->pid > 0 && stress_expect(this->reply, 'r');
    }

    bool collect() {
        const auto exited = this->pid > 0 && wait_ok(this->pid);
        const auto received = exited && read(this->reply, &this->report, sizeof(this->report)) ==
                                            static_cast<ssize_t>(sizeof(this->report));
        if (this->reply >= 0) {
            close(this->reply);
        }
        return received;
    }
};

bool verify_writers(const WriterProcess* writers) {
    StressConnection connection;
    if (!connection.open() || !connection.matches(MINIOS_LAB_SQLITE_FAIR_COMMITS)) {
        return false;
    }
    int32_t total = 0;
    for (int32_t worker = 0; worker < MINIOS_LAB_SQLITE_WRITER_COUNT; ++worker) {
        const auto& result = writers[worker].report;
        char text[MINIOS_LAB_SQLITE_FAIR_TEXT_BYTES]{};
        sqlite3_snprintf(sizeof(text), text, "SELECT v FROM kv WHERE k=%" PRId32 ";",
                         MINIOS_LAB_SQLITE_FAIR_FIRST_KEY + worker);
        int32_t count = 0;
        if (!query_int(connection.db, text, count) || count != result.commits) {
            return false;
        }
        total += count;
        sqlite3_snprintf(sizeof(text), text,
                         "[sqlite-fair] writer=%" PRId32 " commits=%" PRId32 " busy=%" PRIu64 " max_gap=%" PRId32
                         " max_wait_us=%" PRIu64 "\n",
                         worker, result.commits, result.busy, result.max_gap, result.max_wait_us);
        if (!write_all(STDOUT_FILENO, text, strlen(text))) {
            return false;
        }
    }
    return total == MINIOS_LAB_SQLITE_FAIR_COMMITS;
}

bool run_writer_competition() {
    if (fault_init_database() != 0) {
        return false;
    }
    {
        StressConnection setup;
        if (!setup.open()) {
            return false;
        }
        for (int32_t worker = 0; worker < MINIOS_LAB_SQLITE_WRITER_COUNT; ++worker) {
            char sql[MINIOS_LAB_SQLITE_FAIR_TEXT_BYTES]{};
            sqlite3_snprintf(sizeof(sql), sql, "INSERT INTO kv(k,v) VALUES(%" PRId32 ",0);",
                             MINIOS_LAB_SQLITE_FAIR_FIRST_KEY + worker);
            if (!exec_sql(setup.db, sql)) {
                return false;
            }
        }
    }
    int32_t gate[MINIOS_LAB_SQLITE_STRESS_PIPE_ENDS]{};
    if (pipe(gate) != 0) {
        return false;
    }
    WriterProcess writers[MINIOS_LAB_SQLITE_WRITER_COUNT]{};
    char go[MINIOS_LAB_SQLITE_WRITER_COUNT]{};
    bool ok = true;
    for (int32_t worker = 0; worker < MINIOS_LAB_SQLITE_WRITER_COUNT; ++worker) {
        if (!writers[worker].start(worker, gate)) {
            ok = false;
            break;
        }
        go[worker] = 'g';
    }
    close(gate[0]);
    if (ok) {
        ok = write_all(gate[1], go, sizeof(go));
    }
    close(gate[1]);
    for (auto& writer : writers) {
        if (!writer.collect()) {
            ok = false;
        }
    }
    if (!ok || !verify_writers(writers)) {
        return false;
    }
    return verify_database(MINIOS_LAB_SQLITE_FAIR_COMMITS, MINIOS_LAB_SQLITE_FAIR_COMMITS,
                           "[sqlite-fair] verify value=") == 0;
}

int32_t run_stress_mode() {
    if (fault_init_database() != 0 || signal(SIGPIPE, SIG_IGN) == SIG_ERR) {
        return 1;
    }
    int32_t commands[MINIOS_LAB_SQLITE_STRESS_PIPE_ENDS]{};
    int32_t replies[MINIOS_LAB_SQLITE_STRESS_PIPE_ENDS]{};
    if (pipe(commands) != 0) {
        return 1;
    }
    if (pipe(replies) != 0) {
        close(commands[0]);
        close(commands[1]);
        return 1;
    }
    const auto child = fork();
    if (child == 0) {
        close(commands[1]);
        close(replies[0]);
        const auto ok = stress_contender(commands[0], replies[1]);
        close(commands[0]);
        close(replies[1]);
        _exit(ok ? 0 : 1);
    }
    close(commands[0]);
    close(replies[1]);
    const auto ok = child > 0 && stress_holder(commands[1], replies[0]);
    close(commands[1]);
    close(replies[0]);
    if (child < 0 || !wait_ok(child)) {
        return 2;
    }
    if (!ok) {
        return 3;
    }
    const auto verified = verify_database(MINIOS_LAB_SQLITE_STRESS_FINAL_VALUE, MINIOS_LAB_SQLITE_STRESS_FINAL_VALUE,
                                          "[sqlite-stress] verify value=");
    if (verified) {
        return verified;
    }
    constexpr int32_t MINIOS_LAB_SQLITE_FAIR_FAILURE_CODE = 4;
    return run_writer_competition() ? 0 : MINIOS_LAB_SQLITE_FAIR_FAILURE_CODE;
}

int32_t run_fault_mode(int32_t argc, char** argv) {
    if (argc < 3) {
        return 30;
    }
    if (!strcmp(argv[2], "init")) {
        return fault_init_database();
    }
    if (!strcmp(argv[2], "commit") && argc == 4) {
        int32_t value = 0;
        if (parse_fault_int(argv[3], value) != 0) {
            return 31;
        }
        return fault_commit(value);
    }
    if (!strcmp(argv[2], "verify") && argc == 5) {
        int32_t max_value = 0;
        int32_t expected_value = 0;
        if (parse_fault_int(argv[3], max_value) != 0 || parse_fault_int(argv[4], expected_value) != 0) {
            return 31;
        }
        return verify_database(max_value, expected_value, "[sqlite-fault] verify value=");
    }
    return 32;
}
}  // namespace

int main(int32_t argc, char** argv) {
    if (argc == MINIOS_LAB_SQLITE_STRESS_ARGUMENT_COUNT && !strcmp(argv[1], "stress")) {
        return run_stress_mode();
    }
    if (argc >= 2 && !strcmp(argv[1], "fault")) {
        return run_fault_mode(argc, argv);
    }
    const auto locks = check_fcntl_locks();
    if (locks) {
        return 100 + locks;
    }
    const auto wal = check_wal_recovery();
    if (wal) {
        return 200 + wal;
    }
    const auto killed = check_writer_killed();
    if (killed) {
        return 400 + killed;
    }
    const auto writers = check_wal_writers();
    if (writers) {
        return 300 + writers;
    }
    unlink(MINIOS_LAB_SQLITE_DB_PATH);
    char wal_path[128]{};
    char shm_path[128]{};
    build_path(wal_path, MINIOS_LAB_SQLITE_DB_PATH, MINIOS_LAB_SQLITE_WAL_SUFFIX);
    build_path(shm_path, MINIOS_LAB_SQLITE_DB_PATH, MINIOS_LAB_SQLITE_SHM_SUFFIX);
    unlink(wal_path);
    unlink(shm_path);
    return report("sqlite-ok\n");
}
