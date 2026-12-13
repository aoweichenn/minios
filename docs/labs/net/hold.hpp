// Append inside namespace net in net.cpp. Hold one valid, locally produced ACK.
SkBuff* book_ack = nullptr;
void book_deliver_ack() {
    SkBuff* skb = book_ack;
    book_ack = nullptr;
    ipv4_input(skb);
}
