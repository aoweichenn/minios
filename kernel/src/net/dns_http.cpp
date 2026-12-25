#include <arch/smp.hpp>
#include <arch/timer.hpp>
#include <fs/vfs.hpp>
#include <lib/atomic.hpp>
#include <lib/kprintf.hpp>
#include <lib/string.hpp>
#include <net/net.hpp>
#include <sched/sched.hpp>
#include <sync/spinlock.hpp>

namespace net {

namespace {

// ===========================================================================
// RFC 1035 UDP DNS Resolver (queries QEMU/UTM SLIRP 10.0.2.3:53 -> 8.8.8.8:53)
// ===========================================================================

struct __attribute__((packed)) DnsHdr {
    u16 id;
    u16 flags;
    u16 qdcount;
    u16 ancount;
    u16 nscount;
    u16 arcount;
};

struct DnsCacheEntry {
    char host[64];
    u32 ip;
    bool valid;
};

constexpr usize MINIOS_NET_DNS_CACHE_ENTRIES = 16;
sync::IrqSpinLock g_dns_lock;
DnsCacheEntry g_dns_cache[MINIOS_NET_DNS_CACHE_ENTRIES]{};
lib::Atomic<u16> g_dns_txid{0x1200};

bool parse_ipv4_literal(const char* s, u32& out_ip) {
    if (!s || !s[0]) {
        return false;
    }
    u32 octets[4]{};
    usize idx = 0;
    u32 val = 0;
    bool has_digit = false;
    for (usize i = 0;; ++i) {
        char c = s[i];
        if (c >= '0' && c <= '9') {
            val = val * 10 + static_cast<u32>(c - '0');
            if (val > 255) {
                return false;
            }
            has_digit = true;
        } else if (c == '.' || c == '\0') {
            if (!has_digit || idx >= 4) {
                return false;
            }
            octets[idx++] = val;
            val = 0;
            has_digit = false;
            if (c == '\0') {
                break;
            }
        } else {
            return false;
        }
    }
    if (idx != 4) {
        return false;
    }
    out_ip = make_ipv4(static_cast<u8>(octets[0]), static_cast<u8>(octets[1]), static_cast<u8>(octets[2]),
                       static_cast<u8>(octets[3]));
    return true;
}

bool dns_cache_lookup(const char* host, u32& out_ip) {
    sync::IrqLockGuard g(g_dns_lock);
    for (usize i = 0; i < MINIOS_NET_DNS_CACHE_ENTRIES; ++i) {
        if (g_dns_cache[i].valid && strcmp(g_dns_cache[i].host, host) == 0) {
            out_ip = g_dns_cache[i].ip;
            return true;
        }
    }
    return false;
}

void dns_cache_store(const char* host, u32 ip) {
    sync::IrqLockGuard g(g_dns_lock);
    for (usize i = 0; i < MINIOS_NET_DNS_CACHE_ENTRIES; ++i) {
        if (g_dns_cache[i].valid && strcmp(g_dns_cache[i].host, host) == 0) {
            g_dns_cache[i].ip = ip;
            return;
        }
    }
    for (usize i = 0; i < MINIOS_NET_DNS_CACHE_ENTRIES; ++i) {
        if (!g_dns_cache[i].valid) {
            strncpy(g_dns_cache[i].host, host, sizeof(g_dns_cache[i].host) - 1);
            g_dns_cache[i].host[sizeof(g_dns_cache[i].host) - 1] = '\0';
            g_dns_cache[i].ip = ip;
            g_dns_cache[i].valid = true;
            return;
        }
    }
    strncpy(g_dns_cache[0].host, host, sizeof(g_dns_cache[0].host) - 1);
    g_dns_cache[0].host[sizeof(g_dns_cache[0].host) - 1] = '\0';
    g_dns_cache[0].ip = ip;
    g_dns_cache[0].valid = true;
}

// Advance `off` past a DNS wire-format name (handles 0xC0 compression pointers
// cleanly!)
bool dns_skip_name(const u8* pkt, usize pkt_len, usize& off) {
    usize guard = 0;
    while (off < pkt_len && guard++ < 128) {
        u8 len = pkt[off];
        if (len == 0) {
            ++off;
            return true;
        }
        if ((len & 0xC0U) == 0xC0U) {
            if (off + 2 > pkt_len) {
                return false;
            }
            off += 2;
            return true;
        }
        off += 1 + len;
    }
    return false;
}

bool dns_query_server(const char* hostname, u32 dns_server_ip, u32& out_ip, u64 timeout_ticks) {
    u8 query[256]{};
    u16 txid = g_dns_txid.fetch_add(1, lib::MemoryOrder::MINIOS_LIB_ATOMIC_RELAXED_ORDER);

    auto* hdr = reinterpret_cast<DnsHdr*>(query);
    hdr->id = htons(txid);
    hdr->flags = htons(0x0100U);  // Standard query, RD=1 (Recursion Desired)
    hdr->qdcount = htons(1);
    hdr->ancount = 0;
    hdr->nscount = 0;
    hdr->arcount = 0;

    // Encode QNAME labels: "example.com" -> [7]example[3]com[0]
    usize pos = sizeof(DnsHdr);
    const char* p = hostname;
    while (*p != '\0') {
        const char* dot = p;
        while (*dot != '\0' && *dot != '.') {
            ++dot;
        }
        usize lbl_len = static_cast<usize>(dot - p);
        if (lbl_len == 0 || lbl_len > 63 || pos + 1 + lbl_len + 5 >= sizeof(query)) {
            return false;
        }
        query[pos++] = static_cast<u8>(lbl_len);
        memcpy(query + pos, p, lbl_len);
        pos += lbl_len;
        p = (*dot == '.') ? (dot + 1) : dot;
    }
    query[pos++] = 0;  // Root label terminator

    // QTYPE = A (1), QCLASS = IN (1)
    query[pos++] = 0;
    query[pos++] = 1;
    query[pos++] = 0;
    query[pos++] = 1;

    fs::File* sock = sock_create(MINIOS_NET_SOCKET_DGRAM_TYPE);
    if (!sock) {
        return false;
    }

    if (sock_sendto(sock, query, pos, SockAddr{dns_server_ip, 53}) != static_cast<isize>(pos)) {
        sock_close(sock);
        return false;
    }

    auto* resp = new u8[512];
    SockAddr from{};
    isize n = sock_recvfrom_timeout(sock, resp, 512, &from, timeout_ticks);
    sock_close(sock);

    bool found = false;
    if (n >= static_cast<isize>(sizeof(DnsHdr))) {
        auto* rh = reinterpret_cast<const DnsHdr*>(resp);
        u16 r_id = ntohs(rh->id);
        u16 qdcnt = ntohs(rh->qdcount);
        u16 ancnt = ntohs(rh->ancount);
        u16 rflags = ntohs(rh->flags);
        bool is_resp = (rflags & 0x8000U) != 0;
        u8 rcode = static_cast<u8>(rflags & 0x000FU);

        if (r_id == txid && is_resp && rcode == 0 && ancnt > 0) {
            usize off = sizeof(DnsHdr);
            usize rlen = static_cast<usize>(n);
            for (u16 q = 0; q < qdcnt; ++q) {
                if (!dns_skip_name(resp, rlen, off) || off + 4 > rlen) {
                    off = rlen;
                    break;
                }
                off += 4;  // QTYPE + QCLASS
            }
            for (u16 a = 0; a < ancnt && off < rlen; ++a) {
                if (!dns_skip_name(resp, rlen, off) || off + 10 > rlen) {
                    break;
                }
                u16 rtype = static_cast<u16>((static_cast<u16>(resp[off]) << 8) | resp[off + 1]);
                u16 rclass = static_cast<u16>((static_cast<u16>(resp[off + 2]) << 8) | resp[off + 3]);
                u16 rdlen = static_cast<u16>((static_cast<u16>(resp[off + 8]) << 8) | resp[off + 9]);
                off += 10;
                if (off + rdlen > rlen) {
                    break;
                }
                if (rtype == 1 && rclass == 1 && rdlen == 4) {  // Type A, Class IN, 4-byte IPv4!
                    out_ip = make_ipv4(resp[off], resp[off + 1], resp[off + 2], resp[off + 3]);
                    found = true;
                    break;
                }
                off += rdlen;
            }
        }
    }

    delete[] resp;
    return found;
}

// ===========================================================================
// Built-in Kernel HTTP/1.1 Status Server (`httpd`)
// ===========================================================================

lib::Atomic<bool> g_httpd_running{false};
u16 g_httpd_port = 8088;

void httpd_server_thread(void*) {
    fs::File* listen_sock = sock_create(MINIOS_NET_SOCKET_STREAM_TYPE);
    if (!listen_sock || !sock_bind(listen_sock, SockAddr{MINIOS_NET_IPV4_LOOPBACK_ADDR, g_httpd_port}) ||
        !sock_listen(listen_sock, 8)) {
        lib::kprintf("[httpd] Failed to bind port %u\n", g_httpd_port);
        if (listen_sock) {
            sock_close(listen_sock);
        }
        g_httpd_running.store(false, lib::MemoryOrder::MINIOS_LIB_ATOMIC_RELEASE_ORDER);
        sched::exit_current(1);
    }

    lib::kprintf(
        "[httpd] Listening on http://127.0.0.1:%u/ (try: curl "
        "http://127.0.0.1:%u/)\n",
        g_httpd_port, g_httpd_port);

    auto* req_buf = new char[512];
    auto* body_buf = new char[1024];
    auto* resp_buf = new char[1400];

    for (;;) {
        fs::File* conn = sock_accept(listen_sock, nullptr);
        if (!conn) {
            continue;
        }

        isize rn = sock_recv_timeout(conn, req_buf, 511, 150);
        if (rn > 0) {
            req_buf[rn] = '\0';

            // Parse request path (e.g. "GET /df HTTP/1.1")
            char req_path[64] = "/";
            const char* sp1 = req_buf;
            while (*sp1 && *sp1 != ' ') {
                ++sp1;
            }
            if (*sp1 == ' ') {
                ++sp1;
                usize pw = 0;
                while (*sp1 && *sp1 != ' ' && *sp1 != '\r' && *sp1 != '\n' && pw + 1 < sizeof(req_path)) {
                    req_path[pw++] = *sp1++;
                }
                req_path[pw] = '\0';
            }

            usize blen = 0;
            if (strcmp(req_path, "/meminfo") == 0) {
                fs::File* mf = fs::open("/proc/meminfo", fs::MINIOS_FS_OPEN_RDONLY_MODE);
                if (mf) {
                    isize mn = fs::read(mf, body_buf, 1023);
                    if (mn > 0) {
                        blen = static_cast<usize>(mn);
                    }
                    fs::close(mf);
                }
                body_buf[blen] = '\0';
            } else if (strcmp(req_path, "/df") == 0) {
                fs::MiniFsStats st{};
                if (fs::get_minifs_stats(st)) {
                    u64 tot_mib = ((st.total_blocks + 1ULL) * 4ULL) / 1024ULL;
                    u64 free_mib = (st.free_blocks * 4ULL) / 1024ULL;
                    blen = lib::ksnprintf(body_buf, 1024,
                                          "minifs v%u (ext4-style)\nGroups: "
                                          "%u\nSize: %lu MiB (Free: %lu "
                                          "MiB)\n"
                                          "Inodes: %lu (Free: %lu)\nExtMerge: %lu  "
                                          "ExtSplit: %lu\n",
                                          st.version, st.num_groups, tot_mib, free_mib, st.total_inodes, st.free_inodes,
                                          st.ext_coalesces, st.ext_tree_splits);
                }
            } else {
                NetStats nst = get_stats();
                blen = lib::ksnprintf(body_buf, 1024,
                                      "<html><body><h1>Hello from minios 0.9.3-ext4 httpd!</h1>\n"
                                      "<p>Arch: riscv64 rv64gc Sv39 | CPUs: %u | Uptime: %lu "
                                      "s</p>\n"
                                      "<p>Net RX: %lu pkts (%lu B), TX: %lu pkts (%lu B), NAPI "
                                      "polls: "
                                      "%lu</p>\n"
                                      "<p>Endpoints: / , /meminfo , /df</p></body></html>\n",
                                      arch::smp::online_cpus(),
                                      static_cast<u64>(arch::timer::ticks() / static_cast<u64>(100)), nst.rx_packets,
                                      nst.rx_bytes, nst.tx_packets, nst.tx_bytes, nst.napi_polls);
            }

            const char* ctype = (req_path[1] == '\0') ? "text/html" : "text/plain";
            usize hlen = lib::ksnprintf(resp_buf, 1400,
                                        "HTTP/1.1 200 OK\r\n"
                                        "Server: minios-httpd/0.9.3\r\n"
                                        "Content-Type: %s\r\n"
                                        "Content-Length: %lu\r\n"
                                        "Connection: close\r\n\r\n",
                                        ctype, blen);
            sock_send(conn, resp_buf, hlen);
            if (blen > 0) {
                sock_send(conn, body_buf, blen);
            }
        }
        sock_close(conn);
    }
}

bool contains_ci(const char* haystack, usize hlen, const char* needle) {
    usize nlen = strlen(needle);
    if (nlen == 0 || hlen < nlen) {
        return false;
    }
    auto to_lower = [](char c) -> char { return (c >= 'A' && c <= 'Z') ? static_cast<char>(c - 'A' + 'a') : c; };
    for (usize i = 0; i + nlen <= hlen; ++i) {
        bool match = true;
        for (usize j = 0; j < nlen; ++j) {
            if (to_lower(haystack[i + j]) != to_lower(needle[j])) {
                match = false;
                break;
            }
        }
        if (match) {
            return true;
        }
    }
    return false;
}

// Streaming HTTP/1.1 Transfer-Encoding: chunked decoder
struct ChunkDecoder {
    enum State : u8 {
        MINIOS_NET_HTTP_SIZE_LINE_STATE,
        MINIOS_NET_HTTP_DATA_STATE,
        MINIOS_NET_HTTP_DATA_CR_STATE,
        MINIOS_NET_HTTP_DATA_LF_STATE,
        MINIOS_NET_HTTP_DONE_STATE
    };
    State state = MINIOS_NET_HTTP_SIZE_LINE_STATE;
    usize chunk_rem = 0;
    bool saw_hex = false;
    bool skip_ext = false;

    template<typename EmitFn>
    void feed(const char* data, usize len, EmitFn&& emit) {
        for (usize i = 0; i < len && this->state != MINIOS_NET_HTTP_DONE_STATE; ++i) {
            char c = data[i];
            switch (this->state) {
                case MINIOS_NET_HTTP_SIZE_LINE_STATE: {
                    if (c == '\r') {
                        // ignore CR
                    } else if (c == '\n') {
                        if (!this->saw_hex) {
                            break;
                        }
                        this->skip_ext = false;
                        this->saw_hex = false;
                        this->state = (this->chunk_rem == 0) ? MINIOS_NET_HTTP_DONE_STATE : MINIOS_NET_HTTP_DATA_STATE;
                    } else if (c == ';') {
                        this->skip_ext = true;
                    } else if (!this->skip_ext) {
                        i32 d = -1;
                        if (c >= '0' && c <= '9') {
                            d = c - '0';
                        } else if (c >= 'a' && c <= 'f') {
                            d = 10 + (c - 'a');
                        } else if (c >= 'A' && c <= 'F') {
                            d = 10 + (c - 'A');
                        }
                        if (d >= 0) {
                            this->chunk_rem = (this->chunk_rem << 4) | static_cast<usize>(d);
                            this->saw_hex = true;
                        }
                    }
                    break;
                }
                case MINIOS_NET_HTTP_DATA_STATE: {
                    emit(c);
                    if (--this->chunk_rem == 0) {
                        this->state = MINIOS_NET_HTTP_DATA_CR_STATE;
                    }
                    break;
                }
                case MINIOS_NET_HTTP_DATA_CR_STATE: {
                    if (c == '\r') {
                        this->state = MINIOS_NET_HTTP_DATA_LF_STATE;
                    } else if (c == '\n') {
                        this->state = MINIOS_NET_HTTP_SIZE_LINE_STATE;
                    }
                    break;
                }
                case MINIOS_NET_HTTP_DATA_LF_STATE: {
                    this->state = MINIOS_NET_HTTP_SIZE_LINE_STATE;
                    break;
                }
                case MINIOS_NET_HTTP_DONE_STATE: {
                    break;
                }
            }
        }
    }
};

}  // namespace

// ===========================================================================
// Public DNS, HTTP/1.1 curl Client & Built-in httpd API
// ===========================================================================

bool dns_resolve(const char* hostname, u32& out_ip, u64 timeout_ticks) {
    if (!hostname || hostname[0] == '\0') {
        return false;
    }
    if (strcmp(hostname, "localhost") == 0) {
        out_ip = MINIOS_NET_IPV4_LOOPBACK_ADDR;
        return true;
    }
    if (parse_ipv4_literal(hostname, out_ip)) {
        return true;
    }
    if (dns_cache_lookup(hostname, out_ip)) {
        return true;
    }

    // Primary: QEMU/UTM SLIRP built-in DNS forwarder (10.0.2.3:53)
    if (dns_query_server(hostname, MINIOS_NET_IPV4_DNS_ADDR, out_ip, timeout_ticks)) {
        dns_cache_store(hostname, out_ip);
        return true;
    }
    // Fallback: Public DNS 8.8.8.8:53 via SLIRP NAT
    if (dns_query_server(hostname, make_ipv4(8, 8, 8, 8), out_ip, timeout_ticks)) {
        dns_cache_store(hostname, out_ip);
        return true;
    }
    return false;
}

bool http_get(const char* url, bool show_headers, bool head_only, const char* save_path) {
    if (!url || url[0] == '\0') {
        return false;
    }

    const char* p = url;
    if (strncmp(p, "https://", 8) == 0) {
        lib::kprintf(
            "curl: HTTPS/TLS is not supported yet; try http:// (e.g. "
            "http://example.com)\n");
        return false;
    }
    if (strncmp(p, "http://", 7) == 0) {
        p += 7;
    }

    // Parse host[:port][/path]
    char host[128]{};
    u16 port = 80;
    char path[192] = "/";

    usize hw = 0;
    while (*p != '\0' && *p != ':' && *p != '/' && hw + 1 < sizeof(host)) {
        host[hw++] = *p++;
    }
    host[hw] = '\0';
    if (hw == 0) {
        lib::kprintf("curl: invalid URL '%s'\n", url);
        return false;
    }

    if (*p == ':') {
        ++p;
        u32 pval = 0;
        while (*p >= '0' && *p <= '9') {
            pval = pval * 10 + static_cast<u32>(*p - '0');
            ++p;
        }
        if (pval > 0 && pval <= 65535) {
            port = static_cast<u16>(pval);
        }
    }

    if (*p == '/') {
        strncpy(path, p, sizeof(path) - 1);
        path[sizeof(path) - 1] = '\0';
    }

    u32 dst_ip = 0;
    if (!dns_resolve(host, dst_ip, 300)) {
        lib::kprintf("curl: could not resolve host '%s'\n", host);
        return false;
    }

    char ip_str[20];
    format_ipv4(dst_ip, ip_str, sizeof(ip_str));

    fs::File* sock = sock_create(MINIOS_NET_SOCKET_STREAM_TYPE);
    if (!sock) {
        return false;
    }

    if (!sock_connect(sock, SockAddr{dst_ip, port}, 500)) {
        lib::kprintf("curl: failed to connect to %s (%s:%u)\n", host, ip_str, port);
        sock_close(sock);
        return false;
    }

    auto* req = new char[512];
    usize rlen = lib::ksnprintf(req, 512,
                                "%s %s HTTP/1.1\r\n"
                                "Host: %s\r\n"
                                "User-Agent: minios-curl/0.9.3\r\n"
                                "Accept: */*\r\n"
                                "Connection: close\r\n\r\n",
                                head_only ? "HEAD" : "GET", path, host);
    if (sock_send(sock, req, rlen) != static_cast<isize>(rlen)) {
        delete[] req;
        sock_close(sock);
        lib::kprintf("curl: send failed\n");
        return false;
    }
    delete[] req;

    fs::File* save_file = nullptr;
    if (save_path != nullptr) {
        save_file = fs::open(save_path, fs::MINIOS_FS_OPEN_RDWR_MODE | fs::MINIOS_FS_OPEN_CREATE_MASK |
                                            fs::MINIOS_FS_OPEN_TRUNCATE_MASK);
        if (!save_file) {
            lib::kprintf("curl: cannot open '%s' for writing\n", save_path);
            sock_close(sock);
            return false;
        }
    }

    // Stream response: split HTTP headers from body at "\r\n\r\n" + decode
    // chunked encoding
    auto* rx = new char[1024];
    auto* hdr_accum = new char[2048];
    usize hdr_len = 0;
    bool header_done = false;
    bool is_chunked = false;
    ChunkDecoder chunk_dec{};
    u64 body_bytes = 0;
    u64 total_bytes = 0;

    auto emit_body_byte = [&](char c) {
        ++body_bytes;
        if (save_file) {
            fs::write(save_file, &c, 1);
        } else if (c != '\r') {
            lib::kprintf("%c", c);
        }
    };

    auto emit_body_slice = [&](const char* data, usize len) {
        if (len == 0) {
            return;
        }
        if (is_chunked) {
            chunk_dec.feed(data, len, emit_body_byte);
        } else {
            body_bytes += len;
            if (save_file) {
                fs::write(save_file, data, len);
            } else {
                for (usize i = 0; i < len; ++i) {
                    if (data[i] != '\r') {
                        lib::kprintf("%c", data[i]);
                    }
                }
            }
        }
    };

    for (;;) {
        isize n = sock_recv_timeout(sock, rx, 1023, 300);
        if (n <= 0) {
            break;
        }
        total_bytes += static_cast<u64>(n);

        if (!header_done) {
            usize copy = (hdr_len + static_cast<usize>(n) < 2047) ? static_cast<usize>(n) : (2047 - hdr_len);
            memcpy(hdr_accum + hdr_len, rx, copy);
            hdr_len += copy;
            hdr_accum[hdr_len] = '\0';

            usize sep = 0;
            bool found = false;
            for (usize i = 0; i + 3 < hdr_len; ++i) {
                if (hdr_accum[i] == '\r' && hdr_accum[i + 1] == '\n' && hdr_accum[i + 2] == '\r' &&
                    hdr_accum[i + 3] == '\n') {
                    sep = i + 4;
                    found = true;
                    break;
                }
            }
            if (found) {
                header_done = true;
                is_chunked = contains_ci(hdr_accum, sep, "transfer-encoding: chunked");
                if (show_headers || head_only) {
                    for (usize i = 0; i < sep; ++i) {
                        if (hdr_accum[i] != '\r') {
                            lib::kprintf("%c", hdr_accum[i]);
                        }
                    }
                }
                if (!head_only && sep < hdr_len) {
                    emit_body_slice(hdr_accum + sep, hdr_len - sep);
                }
                if (head_only || (is_chunked && chunk_dec.state == ChunkDecoder::MINIOS_NET_HTTP_DONE_STATE)) {
                    break;
                }
            }
        } else {
            emit_body_slice(rx, static_cast<usize>(n));
            if (is_chunked && chunk_dec.state == ChunkDecoder::MINIOS_NET_HTTP_DONE_STATE) {
                break;
            }
        }
    }

    if (!header_done && hdr_len > 0) {
        // Non-standard raw response without \r\n\r\n
        for (usize i = 0; i < hdr_len; ++i) {
            if (hdr_accum[i] != '\r') {
                lib::kprintf("%c", hdr_accum[i]);
            }
        }
    }

    if (save_file) {
        fs::fsync(save_file);
        fs::close(save_file);
        lib::kprintf("Saved %lu body bytes (%lu total) from %s (%s:%u) to %s\n", body_bytes, total_bytes, host, ip_str,
                     port, save_path);
    } else if (body_bytes > 0) {
        lib::kprintf("\n");
    }

    delete[] hdr_accum;
    delete[] rx;
    sock_close(sock);
    return total_bytes > 0;
}

bool start_httpd(u16 port) {
    bool expected = false;
    if (!g_httpd_running.compare_exchange_strong(expected, true)) {
        lib::kprintf("[httpd] Already running on http://127.0.0.1:%u/\n", g_httpd_port);
        return true;
    }
    g_httpd_port = port;
    sched::kthread_create("httpd", httpd_server_thread, nullptr, sched::MINIOS_SCHED_TASK_NICE0_WEIGHT);
    sched::sleep_ticks(2);
    return true;
}

bool contains_ci(const char* haystack, usize hlen, const char* needle) {
    usize nlen = strlen(needle);
    if (nlen == 0 || hlen < nlen) {
        return false;
    }
    auto to_lower = [](char c) -> char { return (c >= 'A' && c <= 'Z') ? static_cast<char>(c - 'A' + 'a') : c; };
    for (usize i = 0; i + nlen <= hlen; ++i) {
        bool match = true;
        for (usize j = 0; j < nlen; ++j) {
            if (to_lower(haystack[i + j]) != to_lower(needle[j])) {
                match = false;
                break;
            }
        }
        if (match) {
            return true;
        }
    }
    return false;
}

// Streaming HTTP/1.1 Transfer-Encoding: chunked decoder
struct ChunkDecoder {
    enum State : u8 {
        MINIOS_NET_HTTP_SIZE_LINE_STATE,
        MINIOS_NET_HTTP_DATA_STATE,
        MINIOS_NET_HTTP_DATA_CR_STATE,
        MINIOS_NET_HTTP_DATA_LF_STATE,
        MINIOS_NET_HTTP_DONE_STATE
    };
    State state = MINIOS_NET_HTTP_SIZE_LINE_STATE;
    usize chunk_rem = 0;
    bool saw_hex = false;
    bool skip_ext = false;

    template<typename EmitFn>
    void feed(const char* data, usize len, EmitFn&& emit) {
        for (usize i = 0; i < len && this->state != MINIOS_NET_HTTP_DONE_STATE; ++i) {
            char c = data[i];
            switch (this->state) {
                case MINIOS_NET_HTTP_SIZE_LINE_STATE: {
                    if (c == '\r') {
                        // ignore CR
                    } else if (c == '\n') {
                        if (!this->saw_hex) {
                            break;
                        }
                        this->skip_ext = false;
                        this->saw_hex = false;
                        this->state = (this->chunk_rem == 0) ? MINIOS_NET_HTTP_DONE_STATE : MINIOS_NET_HTTP_DATA_STATE;
                    } else if (c == ';') {
                        this->skip_ext = true;
                    } else if (!this->skip_ext) {
                        i32 d = -1;
                        if (c >= '0' && c <= '9') {
                            d = c - '0';
                        } else if (c >= 'a' && c <= 'f') {
                            d = 10 + (c - 'a');
                        } else if (c >= 'A' && c <= 'F') {
                            d = 10 + (c - 'A');
                        }
                        if (d >= 0) {
                            this->chunk_rem = (this->chunk_rem << 4) | static_cast<usize>(d);
                            this->saw_hex = true;
                        }
                    }
                    break;
                }
                case MINIOS_NET_HTTP_DATA_STATE: {
                    emit(c);
                    if (--this->chunk_rem == 0) {
                        this->state = MINIOS_NET_HTTP_DATA_CR_STATE;
                    }
                    break;
                }
                case MINIOS_NET_HTTP_DATA_CR_STATE: {
                    if (c == '\r') {
                        this->state = MINIOS_NET_HTTP_DATA_LF_STATE;
                    } else if (c == '\n') {
                        this->state = MINIOS_NET_HTTP_SIZE_LINE_STATE;
                    }
                    break;
                }
                case MINIOS_NET_HTTP_DATA_LF_STATE: {
                    this->state = MINIOS_NET_HTTP_SIZE_LINE_STATE;
                    break;
                }
                case MINIOS_NET_HTTP_DONE_STATE: {
                    break;
                }
            }
        }
    }
};

}  // namespace net
