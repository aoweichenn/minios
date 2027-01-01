#pragma once

#include <lib/types.hpp>
#include <sync/spinlock.hpp>

namespace sched {
struct WaitQueueHead;
}
namespace fs {
struct WatchQueue;
}

namespace fs::detail {

constexpr usize MINIOS_FS_WATCH_RECORD_LIMIT = 512;
constexpr usize MINIOS_FS_WATCH_PAGE_RECORDS = 32;
constexpr usize MINIOS_FS_WATCH_FILTER_LIMIT = 16;
constexpr usize MINIOS_FS_WATCH_SUBTYPE_WORDS = 8;
constexpr u32 MINIOS_FS_WATCH_LENGTH_MASK = 0x7f;
constexpr u32 MINIOS_FS_WATCH_SUBTYPE_SHIFT = 24;
constexpr u32 MINIOS_FS_WATCH_TAG_SHIFT = 8;
constexpr u32 MINIOS_FS_WATCH_META_TYPE = 0;
constexpr u32 MINIOS_FS_WATCH_KEY_TYPE = 1;
constexpr u32 MINIOS_FS_WATCH_LOSS_SUBTYPE = 1;
constexpr u32 MINIOS_FS_WATCH_HEADER_BYTES = 8;

// RV64 little-endian watch_notification header and key_notification payload.
// Metadata notifications expose only the header.
struct WatchRecord {
    u32 kind = 0;
    u32 info = 0;
    u32 serial = 0;
    u32 auxiliary = 0;

    [[nodiscard]] usize size() const { return this->info & MINIOS_FS_WATCH_LENGTH_MASK; }
};
constexpr usize MINIOS_FS_WATCH_KEY_RECORD_BYTES = 16;
static_assert(sizeof(WatchRecord) == MINIOS_FS_WATCH_KEY_RECORD_BYTES);

constexpr WatchRecord key_record(u8 tag, u8 subtype, u32 serial, u32 auxiliary) {
    return {MINIOS_FS_WATCH_KEY_TYPE | (static_cast<u32>(subtype) << MINIOS_FS_WATCH_SUBTYPE_SHIFT),
            static_cast<u32>(sizeof(WatchRecord)) | (static_cast<u32>(tag) << MINIOS_FS_WATCH_TAG_SHIFT), serial,
            auxiliary};
}

constexpr WatchRecord removal_record(u8 tag) {
    return {MINIOS_FS_WATCH_META_TYPE,
            MINIOS_FS_WATCH_HEADER_BYTES | (static_cast<u32>(tag) << MINIOS_FS_WATCH_TAG_SHIFT)};
}

struct WatchRule {
    u32 type = 0;
    u32 value = 0;
    u32 mask = 0;
    u32 subtypes[MINIOS_FS_WATCH_SUBTYPE_WORDS]{};

    [[nodiscard]] bool valid() const {
        return !(this->mask & MINIOS_FS_WATCH_LENGTH_MASK) && !(this->value & ~this->mask);
    }

    [[nodiscard]] bool matches(const WatchRecord& record) const {
        constexpr u32 MINIOS_FS_WATCH_TYPE_MASK = (1U << MINIOS_FS_WATCH_SUBTYPE_SHIFT) - 1;
        constexpr u32 MINIOS_FS_WATCH_WORD_BITS = 32;
        if (this->type != (record.kind & MINIOS_FS_WATCH_TYPE_MASK) || (record.info & this->mask) != this->value) {
            return false;
        }
        const auto subtype = record.kind >> MINIOS_FS_WATCH_SUBTYPE_SHIFT;
        return (this->subtypes[subtype / MINIOS_FS_WATCH_WORD_BITS] & (1U << (subtype % MINIOS_FS_WATCH_WORD_BITS))) !=
               0;
    }
};

struct WatchFilter {
    u32 count = 0;
    u32 reserved = 0;
    WatchRule rules[MINIOS_FS_WATCH_FILTER_LIMIT]{};

    [[nodiscard]] bool accepts(const WatchRecord& record) const {
        for (u32 i = 0; i < this->count; ++i) {
            if (this->rules[i].matches(record)) {
                return true;
            }
        }
        return this->count == 0;
    }
};

// Owned by one notification pipe, serialized by its lock. The producer
// never allocates or waits for space. Peek/consume lets failed copies leave
// the record intact. Loss is reported immediately after the last retained
// record preceding the gap, even if later writes reuse earlier slots.
class WatchBuffer {
public:
    [[nodiscard]] usize capacity() const { return this->capacity_; }
    [[nodiscard]] bool readable() const { return this->count_ || this->loss_; }

    [[nodiscard]] bool resize(usize count) {
        if (this->capacity_ || !count) {
            return false;
        }
        if (count > MINIOS_FS_WATCH_RECORD_LIMIT) {
            return false;
        }
        this->capacity_ = ((count - 1) / MINIOS_FS_WATCH_PAGE_RECORDS + 1) * MINIOS_FS_WATCH_PAGE_RECORDS;
        return true;
    }

    [[nodiscard]] bool set_filter(const WatchFilter& filter) {
        if (filter.reserved || filter.count > MINIOS_FS_WATCH_FILTER_LIMIT) {
            return false;
        }
        for (u32 i = 0; i < filter.count; ++i) {
            if (!filter.rules[i].valid()) {
                return false;
            }
        }
        this->filter_ = filter;
        return true;
    }

    [[nodiscard]] bool post(const WatchRecord& record) {
        if (record.size() != MINIOS_FS_WATCH_HEADER_BYTES && record.size() != sizeof(WatchRecord)) {
            return false;
        }
        if (!this->capacity_ || !this->filter_.accepts(record)) {
            return false;
        }
        const auto tail = (this->head_ + this->count_) % this->capacity_;
        if (this->count_ == this->capacity_) {
            const auto previous = tail ? tail - 1 : this->capacity_ - 1;
            this->gap_[previous] = true;
            return false;
        }
        this->records_[tail] = record;
        this->gap_[tail] = false;
        ++this->count_;
        return true;
    }

    [[nodiscard]] WatchRecord front() const {
        if (this->loss_) {
            return {MINIOS_FS_WATCH_LOSS_SUBTYPE << MINIOS_FS_WATCH_SUBTYPE_SHIFT, MINIOS_FS_WATCH_HEADER_BYTES};
        }
        return this->records_[this->head_];
    }

    void consume() {
        if (this->loss_) {
            this->loss_ = false;
        } else if (this->count_) {
            this->loss_ = this->gap_[this->head_];
            this->head_ = (this->head_ + 1) % this->capacity_;
            --this->count_;
        }
    }

private:
    WatchFilter filter_{};
    WatchRecord records_[MINIOS_FS_WATCH_RECORD_LIMIT]{};
    bool gap_[MINIOS_FS_WATCH_RECORD_LIMIT]{};
    usize head_ = 0;
    usize count_ = 0;
    usize capacity_ = 0;
    bool loss_ = false;
};

// Source lock precedes the subscription lock, then the pipe lock. Callers
// pin the file while changing subscriptions and serialize key mutations.
// No allocation. At most 128 subscriptions are scanned per operation.
[[nodiscard]] i64 subscribe_key(WatchQueue& queue, u32 serial, i32 tag);
void publish_key(u32 serial, u8 subtype, u32 auxiliary);
void retire_key(u32 serial);
void detach_watches(WatchQueue& queue);
}  // namespace fs::detail

namespace fs {
// The pipe owns this queue, its lock and waiters. Detach subscriptions
// before destroying any of the three.
struct WatchQueue {
    sync::IrqSpinLock& lock;
    sched::WaitQueueHead& waiters;
    detail::WatchBuffer buffer{};
};
}  // namespace fs
