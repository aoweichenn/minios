#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>

#include <sqlite3.h>

namespace {
int32_t report(const char* line) {
    const auto size = strlen(line);
    const auto n = write(STDOUT_FILENO, line, size);
    return n == static_cast<ssize_t>(size) ? 0 : 99;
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
}  // namespace

int main() {
    constexpr char MINIOS_LAB_SQLITE_DB_PATH[] = "/tmp/abi/sqlite-rv64.db";
    unlink(MINIOS_LAB_SQLITE_DB_PATH);
    sqlite3* db = nullptr;
    if (sqlite3_open(MINIOS_LAB_SQLITE_DB_PATH, &db) != SQLITE_OK) {
        return 1;
    }
    const auto created = exec_sql(db,
                                  "CREATE TABLE t(id INTEGER PRIMARY KEY, name TEXT);"
                                  "INSERT INTO t(name) VALUES('alpha'),('beta');"
                                  "UPDATE t SET name='gamma' WHERE id=2;");
    sqlite3_close(db);
    db = nullptr;
    if (!created) {
        return 2;
    }
    if (sqlite3_open(MINIOS_LAB_SQLITE_DB_PATH, &db) != SQLITE_OK) {
        return 3;
    }
    sqlite3_stmt* statement = nullptr;
    if (sqlite3_prepare_v2(db, "SELECT id, name FROM t ORDER BY id;", -1, &statement, nullptr) != SQLITE_OK) {
        sqlite3_close(db);
        return 4;
    }
    const char* const expected[] = {"alpha", "gamma"};
    int32_t rows = 0;
    bool ok = true;
    while (sqlite3_step(statement) == SQLITE_ROW) {
        const auto* const name = sqlite3_column_text(statement, 1);
        if (rows >= 2) {
            ok = false;
            break;
        }
        if (!name || strcmp(reinterpret_cast<const char*>(name), expected[rows]) != 0) {
            ok = false;
        }
        ++rows;
    }
    sqlite3_finalize(statement);
    sqlite3_close(db);
    unlink(MINIOS_LAB_SQLITE_DB_PATH);
    if (!ok || rows != 2) {
        return 5;
    }
    return report("sqlite-ok\n");
}
