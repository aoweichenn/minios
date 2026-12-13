// Only for the serialized loopback test, no loss or simultaneous close.
        if ((flags & TCP_ACK) && ack == exact->snd_nxt) {
            if (exact->tcp_state == TcpState::FinWait1) {
                exact->tcp_state = TcpState::FinWait2;
            } else if (exact->tcp_state == TcpState::LastAck) {
                exact->snd_una = ack;
                exact->tcp_state = TcpState::Closed;
            }
        }
