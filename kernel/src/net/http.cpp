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
// Built-in Kernel HTTP/1.1 Status Server (`httpd`)
// ===========================================================================

constexpr usize MINIOS_NET_HTTP_HEADER_BYTES = 2048;
constexpr char MINIOS_NET_HTTP_HEADER_END[] = "\r\n\r\n";
constexpr i32 MINIOS_NET_HTTP_LISTEN_BACKLOG = 8;
lib::Atomic<bool> g_httpd_running{false};
u16 g_httpd_port = 8088;

bool start_listener(fs::File* file) {
    if (!file) {
        return false;
    }
    if (!sock_bind(file, SockAddr{MINIOS_NET_IPV4_LOOPBACK_ADDR, g_httpd_port})) {
        return false;
    }
    return sock_listen(file, MINIOS_NET_HTTP_LISTEN_BACKLOG);
}

void httpd_server_thread(void*) {
    fs::File* listen_sock = sock_create(MINIOS_NET_SOCKET_STREAM_TYPE);
    if (!start_listener(listen_sock)) {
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
                while (*sp1 && pw + 1 < sizeof(req_path)) {
                    if (*sp1 == ' ') {
                        break;
                    }
                    if (*sp1 == '\r' || *sp1 == '\n') {
                        break;
                    }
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
    while (*p && hw + 1 < sizeof(host)) {
        if (*p == ':' || *p == '/') {
            break;
        }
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
    auto* hdr_accum = new char[MINIOS_NET_HTTP_HEADER_BYTES];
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
            // 预留一个尾部零字节。
            const auto room = MINIOS_NET_HTTP_HEADER_BYTES - hdr_len - 1;
            const auto copy = static_cast<usize>(n) < room ? static_cast<usize>(n) : room;
            memcpy(hdr_accum + hdr_len, rx, copy);
            hdr_len += copy;
            hdr_accum[hdr_len] = '\0';

            usize sep = 0;
            bool found = false;
            const auto end_bytes = strlen(MINIOS_NET_HTTP_HEADER_END);
            for (usize i = 0; i + end_bytes <= hdr_len; ++i) {
                if (memcmp(hdr_accum + i, MINIOS_NET_HTTP_HEADER_END, end_bytes) == 0) {
                    sep = i + end_bytes;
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
                const auto body_complete = is_chunked && chunk_dec.state == ChunkDecoder::MINIOS_NET_HTTP_DONE_STATE;
                if (head_only || body_complete) {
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

}  // namespace net
