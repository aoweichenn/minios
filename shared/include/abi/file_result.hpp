#pragma once

#include <stdint.h>

namespace abi {
// 复制、替换和重定向结束共用此返回值。保留原来 0 成功、负值不能删除源的约定。
// 已发布但同步未完成时只能重试同步。重新追加会重复写入数据。
enum class PublishResult : int32_t {
    MINIOS_ABI_FILE_NOT_PUBLISHED = -1,
    MINIOS_ABI_FILE_SYNC_PENDING = -2,
    MINIOS_ABI_FILE_PUBLISH_COMPLETE = 0,
};
// 只有跨挂载或缺少后端支持时才允许 mv 退回复制并按身份删除。
enum class RenameResult : int32_t {
    MINIOS_ABI_RENAME_COMPLETE_RESULT = 0,
    MINIOS_ABI_RENAME_COPY_RESULT = 1,
    MINIOS_ABI_RENAME_FAILED_RESULT = -1,
};
}  // namespace abi
