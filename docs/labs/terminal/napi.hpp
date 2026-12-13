#include "arch/csr.hpp"
extern "C" u32 book_rx(unsigned field);

namespace net {
extern "C" void book_probe() {
    using namespace drivers;
    arch::write_sie(arch::read_sie() & ~arch::SIE_STIE);
    g_napi_wq.init();
    KASSERT(virtio_net::init(), "device");
    virtio_net::get_mac(g_local_mac);
    virtio_net::set_napi_callback(napi_irq_callback);
    auto sample = [](int work) {
        kprintf("[napi] work=%d used=%u last=%u avail=%u mask=%u polls=%lu\n",
                work, book_rx(0), book_rx(1), book_rx(2), book_rx(3),
                g_napi_polls.load());
    };
    auto send = [](unsigned n) {
        unsigned used = book_rx(0);
        for (unsigned i = 0; i < n; ++i) arp_send_request(IP_GATEWAY);
        u64 end = arch::read_time() + arch::timer::TIMEBASE_HZ;
        while (book_rx(0) - used != n)
            KASSERT(arch::read_time() < end, "RX timeout");
    };
    sample(napi_poll(64));
    send(1);
    u64 deadline = arch::read_time() + arch::timer::TIMEBASE_HZ;
    while (!g_napi_scheduled.load()) KASSERT(arch::read_time() < deadline, "IRQ timeout");
    KASSERT(g_napi_wq.waiters.empty(), "no waiter");
    sample(napi_poll(0));
    send(63);
    sample(napi_poll(64));
    sample(napi_poll(64));
    virtio_net::set_rx_irq_enabled(true);
    g_napi_scheduled.store(false);
    send(5);
    deadline = arch::read_time() + arch::timer::TIMEBASE_HZ;
    while (!g_napi_scheduled.load()) KASSERT(arch::read_time() < deadline, "second IRQ");
    sample(napi_poll(2));
    sample(napi_poll(2));
    sample(napi_poll(2));
    sample(napi_poll(2));
    u8 mac[6];
    KASSERT(arp_lookup(IP_GATEWAY, mac), "gateway");
    kprintf("[term] interrupts=%lu frames=%lu tx=%lu\n",
            virtio_net::irq_count(), g_rx_packets.load(), g_tx_packets.load());
}
}  // namespace net
