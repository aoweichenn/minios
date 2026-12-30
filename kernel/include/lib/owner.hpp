#pragma once
namespace lib {
namespace detail {
template<typename T>
void destroy_object(T* object) {
    delete object;
}
}  // namespace detail

// 接管一个可空的独占引用，不分配、不加锁。销毁时按对象的回收协议归还一次。
// get() 只借用，release() 将责任交给接收方。回收动作本身可能阻塞，需在允许的上下文析构。
// 默认只适用单个 new 对象。页、数组和引用计数句柄必须显式指定释放函数。
template<typename T, void (*Dispose)(T*) = detail::destroy_object<T>>
class [[nodiscard]] ScopedOwner {
public:
    explicit ScopedOwner(T* owned) : owned_(owned) {}
    ScopedOwner(const ScopedOwner&) = delete;
    ScopedOwner& operator=(const ScopedOwner&) = delete;
    ~ScopedOwner() {
        if (this->owned_) {
            Dispose(this->owned_);
        }
    }
    [[nodiscard]] T* get() const { return this->owned_; }
    explicit operator bool() const { return this->owned_ != nullptr; }
    T* operator->() const { return this->owned_; }
    T& operator*() const { return *this->owned_; }
    [[nodiscard]] T* release() {
        auto* borrowed = this->owned_;
        this->owned_ = nullptr;
        return borrowed;
    }
    void reset(T* owned = nullptr) {
        if (this->owned_ == owned) {
            return;
        }
        auto* const previous = this->owned_;
        this->owned_ = owned;
        if (previous) {
            Dispose(previous);
        }
    }

private:
    T* owned_;
};
}  // namespace lib
