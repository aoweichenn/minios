static u32 depth;
    ++depth;
    kprintf("[tcp] depth=%u sport=%u dport=%u flags=%02x seq=%u ack=%u win=%u len=%lu sum=%04x\n",
            depth, static_cast<u32>(src_port), static_cast<u32>(dst_port), static_cast<u32>(flags),
            seq, ack, static_cast<u32>(win), payload_len, static_cast<u32>(ntohs(th->checksum)));
    bool ok = ipv4_send(dst_ip, IPPROTO_TCP, skb);
    --depth;
    return ok;
