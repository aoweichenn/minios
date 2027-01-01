#pragma once
#include <stdint.h>
#include <time.h>

namespace sysvipc_tests {
// Run while the timer fixture has shifted CLOCK_REALTIME. Creates and
// removes one private object of each kind; never waits for another task.
[[nodiscard]] bool realtime_status(time_t earliest);
int32_t run(int32_t argc, char** argv);
}  // namespace sysvipc_tests
