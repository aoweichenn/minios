extern "C" void book_net() {
    using namespace net;
    auto* ls = sock_create(SOCK_STREAM);
    auto* c1 = sock_create(SOCK_STREAM);
    auto* c2 = sock_create(SOCK_STREAM);
    auto* listener = static_cast<Socket*>(ls->priv);
    SockAddr addr{IP_LOOPBACK, 8080};
    KASSERT(sock_bind(ls, addr) && sock_listen(ls, 1) && sock_connect(c1, addr), "connect1");
    KASSERT(listener->accept_count == 1 && book_ack, "held ACK");
    auto* child = listener->accept_queue[0];
    kprintf("[pending] queued=%lu listener=%u child=%u client=%u\n", listener->accept_count,
            ls->fops->poll(ls, nullptr), static_cast<u32>(child->tcp_state),
            static_cast<u32>(static_cast<Socket*>(c1->priv)->tcp_state));
    book_deliver_ack();
    KASSERT(!book_ack && sock_connect(c2, addr), "connect2");
    kprintf("[pending] queued=%lu first=%u second=%u\n", listener->accept_count,
            static_cast<u32>(child->tcp_state),
            static_cast<u32>(listener->accept_queue[1]->tcp_state));
    SockAddr p1{}, p2{};
    auto* s1 = sock_accept(ls, &p1);
    auto* s2 = sock_accept(ls, &p2);
    KASSERT(s1 && s2, "accept");
    kprintf("[pending] peer=%u/%u queued=%lu listener=%u\n", static_cast<u32>(p1.port),
            static_cast<u32>(p2.port), listener->accept_count, ls->fops->poll(ls, nullptr));
    fs::close(c1);
    fs::close(c2);
    fs::close(s1);
    fs::close(s2);
    fs::close(ls);
}
