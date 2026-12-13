const u32 flight = s->snd_nxt - s->snd_una;
            const u32 limit = s->peer_win < s->cwnd ? s->peer_win : s->cwnd;
            if (flight >= limit) break;
            if (chunk > limit - flight) chunk = limit - flight;
            seq = s->snd_nxt;
            s->snd_nxt += static_cast<u32>(chunk);
