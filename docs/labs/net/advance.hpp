const u32 delta = ack - exact->snd_una;
            const u32 outstanding = exact->snd_nxt - exact->snd_una;
            const bool acceptable = (flags & TCP_ACK) && delta <= outstanding;
            if (acceptable) exact->peer_win = ntohs(th->window);
            if (acceptable && delta > 0) {
