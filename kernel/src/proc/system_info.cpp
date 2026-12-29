#include <abi/options.hpp>
#include <arch/sbi.hpp>
#include <arch/smp.hpp>
#include <arch/timer.hpp>
#include <bpf/minibpf.hpp>
#include <fs/vfs.hpp>
#include <net/net.hpp>
#include <proc/container.hpp>
#include <proc/detail/calls.hpp>
#include <proc/detail/user_path.hpp>
#include <sched/sched.hpp>

namespace proc::syscall::detail {
namespace {
constexpr usize MINIOS_PROC_DNS_HOST_BYTES = 128;
constexpr usize MINIOS_PROC_HTTP_URL_BYTES = 256;
constexpr u64 MINIOS_PROC_DNS_TIMEOUT_TICKS = 300;
constexpr u64 MINIOS_PROC_PING_TIMEOUT_TICKS = 100;

}  // namespace

i64 system_info(u64 operation, u64 a1, u64 a2, u64 a3) {
    if (sched::current()->pid_ns && operation != MINIOS_PROC_SYSINFO_PS_OP) {
        return -1;
    }
    switch (operation) {
        case MINIOS_PROC_SYSINFO_PS_OP: {
            sched::dump_ps();
            return 0;
        }
        case MINIOS_PROC_SYSINFO_DF_OP: {
            fs::MiniFsStats st{};
            const auto ready = fs::get_minifs_stats(st);
            if (!ready) {
                return -1;
            }
            const auto copied = copy_to_user(a1, &st, sizeof(st));
            return copied ? 0 : -1;
        }
        case MINIOS_PROC_SYSINFO_IFCONFIG_OP: {
            net::dump_ifconfig();
            return 0;
        }
        case MINIOS_PROC_SYSINFO_ARP_OP: {
            net::dump_arp();
            return 0;
        }
        case MINIOS_PROC_SYSINFO_NETSTAT_OP: {
            net::dump_netstat();
            return 0;
        }
        case MINIOS_PROC_SYSINFO_PING_OP: {
            return net::ping(static_cast<u32>(a1), static_cast<u16>(a2), a3 ? a3 : MINIOS_PROC_PING_TIMEOUT_TICKS);
        }
        case MINIOS_PROC_SYSINFO_DNS_OP: {
            char host[MINIOS_PROC_DNS_HOST_BYTES];
            u32 ip = 0;
            const auto copied = copy_str_from_user(host, a1, sizeof(host));
            if (!copied) {
                return -1;
            }
            const auto resolved = net::dns_resolve(host, ip, MINIOS_PROC_DNS_TIMEOUT_TICKS);
            if (!resolved) {
                return -1;
            }
            const auto stored = copy_to_user(a2, &ip, sizeof(ip));
            return stored ? 0 : -1;
        }
        case MINIOS_PROC_SYSINFO_HTTP_GET_OP: {
            char url[MINIOS_PROC_HTTP_URL_BYTES];
            UserPath save;
            const char* save_ptr = nullptr;
            if (!copy_str_from_user(url, a1, sizeof(url))) {
                return -1;
            }
            if (a3 != 0) {
                if (!save.load(a3)) {
                    return -1;
                }
                save_ptr = save.data();
            }
            bool show_hdr = (a2 & command::MINIOS_ABI_HTTP_SHOW_HEADER_MASK) != 0;
            bool head_only = (a2 & command::MINIOS_ABI_HTTP_HEAD_ONLY_MASK) != 0;
            return net::http_get(url, show_hdr, head_only, save_ptr) ? 0 : -1;
        }
        case MINIOS_PROC_SYSINFO_HTTPD_OP: {
            return net::start_httpd(static_cast<u16>(a1 ? a1 : net::MINIOS_NET_HTTP_SERVER_PORT)) ? 0 : -1;
        }
        case MINIOS_PROC_SYSINFO_BPF_GET_OP: {
            return static_cast<i64>(bpf::map_get(static_cast<u32>(a1)));
        }
        case MINIOS_PROC_SYSINFO_UPTIME_OP: {
            UserUptime ut{};
            ut.ticks = arch::timer::ticks();
            ut.cpus = arch::smp::online_cpus();
            ut.tasks = sched::total_tasks();
            return copy_to_user(a1, &ut, sizeof(ut)) ? 0 : -1;
        }
        case MINIOS_PROC_SYSINFO_POWEROFF_OP: {
            sbi::shutdown(false);
        }
        case MINIOS_PROC_SYSINFO_REBOOT_OP: {
            sbi::reboot();
        }
        case MINIOS_PROC_SYSINFO_CONTAINER_OP: {
            char cname[32] = "box0";
            if (a1 != 0) {
                const auto copied = copy_str_from_user(cname, a1, sizeof(cname));
                if (!copied) {
                    return -1;
                }
            }
            const auto mem_pg = a2;
            const auto cpu_q = a3;
            return proc::container::run_container_demo(cname, mem_pg, cpu_q,
                                                       /*verbose=*/true)
                       ? 0
                       : -1;
        }
        default: {
            return -1;
        }
    }
}
}  // namespace proc::syscall::detail
