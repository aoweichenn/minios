kprintf("[ring] avail=%u slot=%u head=%u flags=%u sector=%lu used=%u id=%u status=%u\n",
            static_cast<u32>(g_avail->idx), static_cast<u32>((g_avail->idx - 1U) % QSIZE),
            static_cast<u32>(g_avail->ring[(g_avail->idx - 1U) % QSIZE]),
            static_cast<u32>(g_desc[1].flags), g_req_hdr->sector,
            static_cast<u32>(g_last_used_idx),
            g_used->ring[(g_last_used_idx - 1U) % QSIZE].id, static_cast<u32>(*g_req_status));
