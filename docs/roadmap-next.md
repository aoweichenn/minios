# MiniOS 第 20 课之后的演进规划

**v0.3 · 第一轮验收**　[BusyBox 管道、VMA 索引和测试结果](pipeline-results.md)已完成。后续方向从第二轮开始讨论。第 00～20 课的分支和学习顺序保持不变。

## 我们想把 MiniOS 做到哪一步

继续以 RISC-V 64 和 QEMU virt 为实验环境，暂时不扩充硬件和驱动种类。建议把下一阶段的目标定为**让未经 MiniOS 专门改写的用户程序，能够使用通用系统调用组合起来工作**。

先争取做到三件事。第一，在 BusyBox Shell 里用管道处理文件。第二，运行一个从用户态收发网络请求的服务。第三，让程序更新磁盘上的数据，遇到故障后还能解释哪些内容已经保存。更远的目标包括运行 SQLite、在来宾系统内编译一个 C 程序，最后尝试用 MiniOS 构建自身。

**第一轮已经完成。** 静态 BusyBox 已能用三条外部命令经两根管道处理文件。VMA 已加入四种插入负载，顺序构建和乱序插入分别走链表两端与按需维护的 AVL 索引。下面保留验收设计。

**第二轮已通过回环、存储和进程实验。** [验收记录](services-storage-process.md)列出多核索引对照、调度实测、MiniFS 冷恢复和进程组测试。控制终端、动态加载与设备断电模型仍需单独实验。

**第三轮进展见 [逐项验收记录](next-progress.md)。** 相对路径/权限（64 项补充组）/符号链接、文件映射（含 `MAP_GROWSDOWN` 自动扩张与 `madvise(MADV_DONTNEED)`）、动态 ELF 与最小 `/lib`、PTY 控制终端与作业控制、实时信号队列、realtime 时钟设置与 timerfd 时钟跳变取消、IPv6 回环/UDP 连接、SQLite WAL/多进程记录锁与读者快照/检查点/强杀回滚/块层写失败与乱序撕裂掉电扫描、非零 `stat`/`statx` 时间戳与 `utimensat`、进程 capabilities、POSIX ACL/扩展属性（按需分配，xattr 单值 64 KiB，MiniFS 链式块持久化）、文件 capability xattr、ambient capabilities 与 exec 转换、securebits/setuid/setgid 执行规则、独立 fsuid/fsgid、用户命名空间（unshare/clone(CLONE_NEWUSER)/setns/uid_map/gid_map/setgroups、tmpfs/overlayfs（最多 8 层 lowerdir 合并、`::` data-only 下层、opaque/redirect_dir/followdata/metacopy/lowerdir+/datadir+/default_permissions/index/nfs_export/uuid/xino/volatile/exportfs 句柄/overlay 符号链接及 copy-up 索引/overlay socket 节点）superblock 与 ACL/文件 capability 命名空间映射，以及组合 unshare/clone 创建其他命名空间）、嵌套 PID 命名空间与 PID 1 退出清理（unshare/setns/ns-pid/nested-pid）、挂载命名空间与每命名空间挂载表（unshare/setns/ns-mnt/mount/umount2 tmpfs/ramfs/overlayfs（tmpfs mode/uid/gid/nr_inodes/nr_blocks/size/noswap/huge（2 MiB order-9 后端分配、配额/失败回退与截断回收、`MADV_HUGEPAGE`/`MADV_NOHUGEPAGE` 提示与 `huge=advise` 分配）/mpol、ramfs mode）/非零 flags/remount/跨卸载打开文件/目录与文件 bind/递归 bind/MS_MOVE/共享、slave 与 unbindable 传播/跨路径 peer 映射、shared+slave 混合、递归 bind 嵌套传播/同路径堆叠挂载与逐层卸载/传播一致性/MNT_EXPIRE、MNT_FORCE、UMOUNT_NOFOLLOW 与 cwd 占用检查）、UTS 命名空间（unshare/setns/ns-uts/uname/hostname/domainname）、IPC 命名空间（unshare/setns/ns-ipc/System V 消息队列、信号量与共享内存）、网络命名空间（unshare/setns/ns-net/独立回环端口空间）、时间命名空间（unshare/clone3(CLONE_NEWTIME)/setns/ns-time/timens_offsets/时钟偏移、nanosleep/clock_nanosleep/timerfd/POSIX timer 偏移、SIGEV_THREAD_ID 与 CPU 时钟）、clone3 线程创建（CLONE_THREAD/TLS/TID 写入与退出清零）及多级 set_tid/CLONE_NEWPID/pidfd_open（PIDFD_NONBLOCK/PIDFD_THREAD）/pidfd_send_signal（SI_TKILL/SI_USER/完整 siginfo_t/PIDFD_SIGNAL_*）/pidfd_getfd/PIDFD_GET_*_NAMESPACE/pidfd fdinfo/CLONE_PARENT/CLONE_PTRACE/CLONE_UNTRACED/CLONE_VFORK/CLONE_INTO_CGROUP/CLONE_VM（非线程共享地址空间）/CLONE_FILES（非线程共享 fd 表）/CLONE_IO（共享 IoContext 生命周期）/CLONE_SYSVSEM（共享 System V SEM_UNDO 列表与 unshare(CLONE_SYSVSEM)）与 cgroup 命名空间（unshare/setns/ns-cgroup/`cgroup` 视图、Cgroup 层次与 `cgroup2` 挂载隔离/控制文件视图，含 cpuset/cpu/io/memory/hugetlb/pids 控制器委派与统计、[2 MiB 显式大页的预留和缺页计费](next-progress.md#显式大页与分层计费)、cpuset 的 CPU 和单节点内存集合、进程亲和性与实际调度约束、io.stat 和 io.max（单块设备、父子组共享限额、在返回用户态前限速）、cpu.weight/cpu.weight.nice/cpu.idle/cpu.max.burst/cpu.uclamp.* 与 cpu.stat（运行时间按子树累计）/cpu.stat.local、memory.stat/memory.swap.*（current/max/high/peak/events，memory.peak/memory.swap.peak 按打开描述符局部水位重置，memory.swap.high 过载睡眠限流）、cgroup.stat、cgroup.max.depth/cgroup.max.descendants、cgroup.freeze/cgroup.kill、cgroup.type 线程模式/线程域与 domain invalid 约束、线程子树控制器限制与 cgroup.procs/cgroup.threads 线程域迁移语义、PID 0/跨 PID 命名空间解析与线程组迁移、cgroup2 选项 nsdelegate、memory_recursiveprot、memory_localevents、pids_localevents（按发起组统计 fork 拒绝），memory.high/memory.low/memory.min/memory.reclaim/memory.events.local（层级保护、兄弟组按实际需求分配、匿名页和文件页共同遵守回收顺序）、memory.oom.group 与 cgroup.pressure、cpu.pressure/memory.pressure/io.pressure/irq.pressure（本组独立开关、按层累计，含 VirtIO 块设备同步等待、外层中断耗时和 [PSI 阈值通知](next-progress.md#中断压力和阈值通知)；参考 Linux 未启用 PSI，由 MiniOS 专属分支验证））、`/proc` PID 目录枚举与 `/proc/<pid>` 的 status/stat/comm/cmdline/environ/maps/limits/oom_score_adj/oom_score/statm/coredump_filter/wchan/timerslack_ns/fd/fdinfo/task 与 `ns/pid_for_children` 及 name/pdeathsig/no_new_privs/dumpable/auxv/timerslack/timing/thp/io_flusher/child_subreaper/PR_SET_VMA_ANON_NAME/PR_SET_PTRACER prctl、Yama ptrace_scope 与 ptrace 凭证/dumpable 权限、`/proc/sys/kernel/core_pattern`/`core_uses_pid` 与支持文件映射缺失页恢复、`@`/`@@` AF_UNIX 套接字 helper 的 ELF core 生成、seccomp 严格模式与经典 BPF 过滤（PR_SET_SECCOMP、seccomp syscall、每线程独立过滤链、TSYNC/TSYNC_ESRCH/LOG/SPEC_ALLOW/NEW_LISTENER/WAIT_KILLABLE_RECV/RESTART_BEFORE_RECV、严格模式线程级终止、TRAP/KILL 动作与 coredump、actions_logged 与 LOG/KILL 审计记录、用户通知 FD 的 RECV/SEND/ID_VALID/SET_FLAGS/ADDFD 与 CONTINUE/伪造返回值/ENOSYS/接收前信号重启）、外部 IPv6 NDP/TCP、RA/SLAAC、RA 生命周期老化、IPv6 扩展首部、非原子分片重组、组播成员/回显、MLDv2 组播报告与查询响应、MLDv1 兼容报告模式、源特定组播通道与源过滤与离线 DNS/UDP、`/proc/net/xfrm_state` 传输/隧道模式 SAD/SA 配置与 64 序列抗重放、AH/ESP HMAC-SHA256/384/512 ICV 与 ESP AES-128/192/256-CBC、8 MiB 稀疏映射、trace 三模式、固定到达速率尾延迟与 32 连接慢读者、存储写入乱序/扇区撕裂模型、来宾内 TinyCC 编译并运行 C 程序已纳入回归；外部 IPv6 公网路由/真实 DNS/通用多接口组播路由与其余 IPsec 边界（已支持源特定组播通道 join/leave 与 MLDv1 兼容报告模式，MiniOS `/proc/net/xfrm_state` 传输/隧道模式 SAD/SA 文本配置、`NETLINK_XFRM` 最小子集、策略选择器 allow/block/ipsec、64 序列抗重放、AH/ESP ESN 64 位扩展序列与 ICV、AH/ESP HMAC-SHA256/384/512 ICV（支持 96 位至摘要长度截断）与 ESP AES-128/192/256-CBC 双向处理及坏 ICV 丢弃；已补充 PF_KEY 最小子集（`AF_KEY`/`PF_KEY_V2` `SOCK_RAW`，创建需 `CAP_NET_ADMIN`，`SADB_GETSPI`/`ADD`/`UPDATE`/`DELETE`/`GET`/`DUMP`/`FLUSH` 与 `SADB_X_SPDADD`/`SPDUPDATE`/`SPDDELETE`/`SPDDELETE2`/`SPDGET`/`SPDDUMP`/`SPDFLUSH`，IPv6 传输/隧道与 IPv4 传输/隧道 AH/ESP HMAC-SHA256/384/512 / ESP AES-128/192/256-CBC SA、1 至 6 模板（transport/tunnel）策略与优先级（支持 reqid、模板端点地址与 SPI，inbound/outbound/fwd 方向，fwd 单播与 IPv6 隧道组播转发待统一验证；`SADB_X_SPDADD`/`SPDUPDATE`/`SPDGET`/`SPDDUMP`/`SPDEXPIRE`/`ACQUIRE`/`MIGRATE` 保存、回报并迁移完整模板序列），`GET`/`DUMP` 返回密钥而写操作不回传密钥，错误经 `sadb_msg_errno` 返回；`SADB_GETSPI` 与 NETLINK_XFRM `ALLOCSPI` 按请求 SPI 范围（缺省 0x100..0x0fffffff）分配未占用 SPI 并建立 LARVAL SA（GET/DUMP 可见、无密钥、数据面跳过），`SADB_UPDATE`/NETLINK_XFRM `UPDSA` 提供密钥后转为 MATURE；PF_KEY SA 支持 NAT-T 扩展 `SADB_X_EXT_NAT_T_TYPE`（仅 `UDP_ENCAP_ESPINUDP=2`）、`SADB_X_EXT_NAT_T_SPORT`/`DPORT` 与 `SADB_X_EXT_NAT_T_OA` 解析，GET/DUMP/EXPIRE 回报 TYPE/SPORT/DPORT（OA 不回传）；PF_KEY `SADB_X_MIGRATE` 解析选择器与 IPSEC 策略中 1 至 6 对旧/新 `sadb_x_ipsecrequest`（含 IPv4/IPv6 sockaddr 对、reqid 与协议/模式一致性）及可选 `SADB_X_EXT_KMADDRESS`，原子校验重复/空新地址/策略模板/状态碰撞并迁移匹配 SA 的源/目的与隧道端点（保留 SPI/密钥/计数/lifetime）同时更新策略模板端点/协议/模式，向全部 PF_KEY 套接字广播完整 `SADB_X_MIGRATE` 消息（含选择器地址、可选 KMADDRESS、IPSEC 策略扩展及全部旧/新 bundle，seq/pid 为 0），失败时按请求序列返回基础错误响应；SA 支持非零有限 lifetime（hard/soft 字节/包计数与 add/use 秒，PF_KEY 0 或最大值为无限，NETLINK_XFRM 用 `UINT64_MAX` 表示无限），GET/DUMP 返回配置与当前计数/时间，软过期广播 DYING 并保持可用一次、硬过期移除 SA 并广播 DEAD，NETLINK_XFRM 在 `XfrmUsersaInfo.lft/curlft` 报告并在组 2 广播 `XFRM_MSG_EXPIRE`（`xfrm_user_expire.hard` 区分软/硬）；SPD/策略支持非零有限 lifetime（hard/soft 字节/包计数与 add/use 秒，PF_KEY `SADB_X_SPDADD`/`SPDUPDATE` 与 NETLINK_XFRM `NEWPOLICY`/`UPDPOLICY` 保存并在 `SPDGET`/`SPDDUMP`/`GETPOLICY` 的 `lft/curlft` 回报，匹配流量统计字节/包与使用时间，软过期广播并保持策略（每 30 秒重发软提醒）、硬过期移除策略，NETLINK_XFRM 向 EXPIRE 组 2 广播 `XFRM_MSG_POLEXPIRE`（`xfrm_user_polexpire.hard` 区分软/硬并附带 `XFRMA_POLICY_TYPE` 与模板），并支持用户发送 `XFRM_MSG_POLEXPIRE` 请求模拟软/硬过期；PF_KEY 以 MiniOS 扩展 `SADB_X_SPDEXPIRE` 向全部 PF_KEY 套接字广播策略快照，硬过期后策略已移除且 `SPDGET` 返回 `ENOENT`，Linux 6.12 `af_key` 的 `key_notify_policy_expire` 为空实现）；NETLINK_XFRM 支持 `MIGRATE`（解析 1 至 6 个 `xfrm_user_migrate` bundle，原子校验重复/空新地址/策略模板/状态碰撞并对全部匹配 SA 与策略模板迁移，向 MIGRATE 组 7 广播每个 bundle 一个 `XFRMA_MIGRATE` 属性及 KMADDRESS/POLICY_TYPE）、`MIGRATE_STATE`（按 family/daddr/SPI/proto 与 `old_mark` 精确查找单个 SA，迁移到新端点/地址族/reqid/selector，支持 `UPDATE_H2H_SEL` 从新端点派生主机选择器并保留旧选择器其余字段与 `CLEAR_OFFLOAD` 空操作，保留密钥/序列/计数/lifetime；支持 `XFRMA_MARK` 更新 mark 并校验通配碰撞、`XFRMA_ENCAP` 更新或 type=0 移除（同步清除 mtimer/NAT keepalive）、`XFRMA_SET_MARK`/`XFRMA_SET_MARK_MASK`、`XFRMA_MTIMER_THRESH`（要求有效 ENCAP 且 SA_DIR 非 OUT，并作为 NAT-T 入站源地址/端口变更映射事件的节流秒数，向 NETLINK_XFRM MAPPING 组 8 广播 `xfrm_user_mapping` 并经 PF_KEY 广播 `SADB_X_NAT_T_NEW_MAPPING`）与 `XFRMA_NAT_KEEPALIVE_INTERVAL`（非零要求 ENCAP，控制出站 NAT-T SA 空闲 keepalive 间隔），向 MIGRATE 组 7 广播带实际 `new_sel`、按请求附带的 `XFRMA_MARK`、继承/更新/移除哨兵 `XFRMA_ENCAP`、`XFRMA_SET_MARK`/`SET_MARK_MASK`、`MTIMER_THRESH`/`NAT_KEEPALIVE_INTERVAL` 与 `XFRMA_SA_DIR` 的事件；`XFRMA_OFFLOAD_DEV` 等未支持属性返回 `EOPNOTSUPP`）、`GETSADINFO`/`GETSPDINFO`（固定单桶计数与 SAD/SPD 统计属性；`GETSPDINFO` 返回 IPv4/IPv6 哈希前缀阈值属性，`NEWSPDINFO` 可配置并校验阈值，默认 32/32 与 128/128）、`SETDEFAULT`/`GETDEFAULT`（配置/查询无匹配策略时的 in/out/fwd 默认动作，fwd 待统一验证）、`GETSA` DUMP 的 `XFRMA_ADDRESS_FILTER` 源/目的前缀过滤、`NEWSA`/`UPDSA`/`GETSA` 保存/回报 selector、reqid、`XFRMA_SA_DIR`、`XFRMA_MARK`（校验 `(value & mask) == value`，状态/策略精确 mark 查询与状态通配 mark 冲突检查，数据面按流 mark 与 `(flow_mark & mask) == value` 匹配，支持 IPv4/IPv6 套接字 `SO_MARK` 读写（设置需 `CAP_NET_ADMIN`，入站包 mark 固定 0））、`XFRMA_ALG_AUTH`/`XFRMA_ALG_AUTH_TRUNC` 与 `XFRMA_ALG_CRYPT`（认证支持 `hmac(sha256)`/`hmac(sha384)`/`hmac(sha512)` 且截断上限分别为 256/384/512 位、96 位起 32 位步进；ESP 加密支持 `cbc(aes)` 128/192/256 位密钥和 `rfc3686(ctr(aes))` 160/224/288 位密钥材料，`XFRMA_ALG_AEAD` 支持 `rfc4106(gcm(aes))`（CTR 和 GCM 待验证））、`XFRMA_ENCAP`（仅 `UDP_ENCAP_ESPINUDP=2`；已支持 IPv4/IPv6 ESP 传输/隧道模式 NAT-T UDP 封装与按入站 `UDP_ENCAP` 套接字解封装，并支持 UDP `UDP_ENCAP`（SOL_UDP option 100）读写）、`XFRMA_SEC_CTX`（8 字节头 + 至多 64 字节上下文，校验 `len/ctx_len`）、`XFRMA_SET_MARK`/`XFRMA_SET_MARK_MASK`（缺省 mask `0xffffffff`）、`XFRMA_MTIMER_THRESH`（要求有效 ENCAP 且 SA_DIR 非 OUT，并作为 NAT-T 源地址/端口变更映射事件的节流秒数）与 `XFRMA_NAT_KEEPALIVE_INTERVAL`（`NEWSA`/`UPDSA` 非零要求 ENCAP 且 `SA_DIR=OUT`；ESP NAT-T SA 在最近流量后达到间隔时由周期任务直接发送单字节 `0xff` UDP keepalive，源/目的地址取自 SA、端口取自 ENCAP、mark 取自 `XFRMA_SET_MARK`，流量更新最近使用时间），NAT-T 入站源地址/端口变更按 `mapping_maxage` 节流向 NETLINK_XFRM MAPPING 组 8 广播 `xfrm_user_mapping` 并经 PF_KEY 广播 `SADB_X_NAT_T_NEW_MAPPING`（均携带旧/新源地址与端口），`GETSA`/`DUMP` 回报上述完整状态属性，`EXPIRE` 事件回报 `XFRMA_MARK` 与 `XFRMA_SA_DIR`；策略 `NEWPOLICY`/`UPDPOLICY` 支持 in/out/fwd 方向（`fwd` 独立检查单播与 IPv6 隧道组播，待统一验证）并保存/回报 `XFRMA_MARK` 与 `XFRMA_SEC_CTX`（`NEWPOLICY` 已存在返回 `EEXIST`，`UPDPOLICY` 存在替换、不存在创建），selector 路径查找/删除/`POLEXPIRE` 按精确 mark 与安全上下文匹配（index 路径校验方向与 mark）并在 `GETPOLICY`/`DUMP`/`POLEXPIRE`/`ACQUIRE` 事件回报，（`GETPOLICY`/`DUMP`/`POLEXPIRE`/`MIGRATE` 同样支持 FWD 方向并在 `GETSPDINFO` 统计 `fwdcnt`/`fwdscnt`），并修正全部 Linux UAPI 消息编号；以及 `NEWAE`/`GETAE` 与 `xfrm_aevent_id`（均按精确 mark 查找并带回 `XFRMA_MARK`/`XFRMA_SA_DIR`）：GETAE 总是返回 `XFRMA_LTIME_VAL`/`XFRMA_REPLAY_VAL` 并按 flags 附带阈值，NEWAE 可更新当前 lifetime、replay 状态、阈值与 `XFRMA_SA_EXTRA_FLAGS` 并向 AEVENTS 组广播 `XFRM_AE_CU` 事件，NEWSA/UPDSA 保存阈值和额外标志；入站 replay 序列相对上次事件累计达到 `REPLAY_THRESH`（0 禁用）或事件计时达到 `ETIMER_THRESH` 秒时向 AEVENTS 组广播带 `XFRM_AE_RVAL|CR` / `XFRM_AE_LVAL|CE` 的 `XFRM_MSG_NEWAE` 事件；MiniOS `ipv6` 专属回归覆盖 SA/SP CRUD/DUMP、优先级与错误码、PF_KEY `SADB_REGISTER` 算法能力回复（3 项认证算法 SHA2-256/384/512 与 AES-CBC 128..256 位密钥、AES-CTR 160..288 位密钥材料和三种 AES-GCM 标签长度（CTR 和 GCM 待验证））与协议订阅、缺 SA 时 `SADB_ACQUIRE` 异步广播（IPv4 隧道策略模板）、PF_KEY `SADB_GETSPI` 与 NETLINK_XFRM `ALLOCSPI` LARVAL SPI 分配/升级、NETLINK_XFRM 组 1/2/5/7/8 订阅、缺 SA 时 `XFRM_MSG_ACQUIRE`、软/硬过期时 `XFRM_MSG_EXPIRE` 与 `NEWAE` 更新时 `XFRM_AE_CU` 事件广播、`NEWAE`/`GETAE`（`LTIME_VAL`/`REPLAY_VAL`/`REPLAY_THRESH`/`ETIMER_THRESH`/`SA_EXTRA_FLAGS`）、NETLINK_XFRM 单/多模板策略配置/查询（多模板数组 2 至 6 个模板的 CRUD/GET/DUMP、reqid/SPI/端点保持、更新与删除、非法长度/模板数/模式/协议/地址族错误码、双模板迁移，以及 ESP+AH 双模板 IPv4 回环数据面与缺少模板 SA 时丢弃计数）、PF_KEY/NETLINK_XFRM 的 IPv4 SA/策略配置（含 FWD 策略 CRUD/GET/DUMP/SPDINFO 计数/软硬 POLEXPIRE 事件、PF_KEY 广播方向 3 与 NETLINK_XFRM/PF_KEY FWD 策略迁移、`/proc` `fwd` 解析/格式化/删除，以及仅存在 FWD 策略时本机 IPv4/IPv6 回环仍按 SA 处理）、PF_KEY 配置后的 AH 双向实际流量、PF_KEY `SADB_X_SPDADD`/`SPDUPDATE`/`SPDGET`/`SPDDELETE` 多模板（reqid 与隧道端点地址往返、超过 6 模板与非法协议拒绝）、`/proc` 多模板 `esp,ah:tunnel` 及单模板 `ah tunnel` 解析/格式化/删除、PF_KEY `SADB_X_MIGRATE` 单/多 bundle（含 6 bundle 广播、KMADDRESS 与碰撞原子失败）隧道端点迁移与迁移后流量、PF_KEY/NETLINK_XFRM 非零有限 lifetime（hard/soft 包/字节/时间）与 `SADB_EXPIRE`/`XFRM_MSG_EXPIRE` 通知、策略 lifetime（包计数软/硬触发与 add 时间 1/2 秒软/硬过期）及 `SADB_X_SPDEXPIRE`/`XFRM_MSG_POLEXPIRE` 事件与 `XFRM_MSG_POLEXPIRE` 请求处理、NETLINK_XFRM `NEWAE`/`GETAE`（lifetime/replay/阈值/SA_EXTRA_FLAGS、AEVENTS 更新事件与 replay/事件计时阈值超限 AEVENT）、`MIGRATE` 单/多 bundle（含 6 bundle 事件上限、KMADDRESS 与碰撞原子失败）端点迁移与组 7 事件、`MIGRATE_STATE` 显式/派生选择器迁移与组 7 事件（含 `old_mark` 精确查找、`MARK`/`ENCAP`/`SET_MARK`/`SET_MARK_MASK`/`MTIMER_THRESH`/`NAT_KEEPALIVE_INTERVAL` 更新/校验与 encap type=0 移除事件）、NETLINK_XFRM `NEWSA`/`UPDSA`/`GETSA`/`DUMP`/`EXPIRE` 的 `MARK`/`ENCAP`/`SEC_CTX`/`SET_MARK`/`MTIMER_THRESH`/`NAT_KEEPALIVE_INTERVAL` 属性与精确 mark GET/DEL/GETAE/NEWAE、`NEWPOLICY`/`UPDPOLICY`/`GETPOLICY`/`DUMP`/`POLEXPIRE` 的 mark/sec_ctx 保存/回报/替换/创建与 `EEXIST`、mark 与 sec_ctx 身份区分、mark 策略不拦截未标记 IPv4 回环流量、`SO_MARK` 套接字选项读写/非法长度与已标记/未标记 IPv4 回环流量按 mark 策略放行/丢弃、Linux UAPI 消息编号与 REPORT/MAPPING EINVAL、`GETSADINFO`/`GETSPDINFO` 与 `NEWSPDINFO` IPv4/IPv6 阈值、`SETDEFAULT`/`GETDEFAULT` 默认策略与 `GETSA` DUMP 地址过滤、IPv4 回环 AH/ESP 传输与隧道实际收发及 block 丢弃、IPv4 传输/隧道与 IPv6 peer 往返 ESP NAT-T UDP 封装/解封装（含 `UDP_ENCAP` 选项读写/非法值/封装端口不向普通 UDP 套接字投递、源端口变更 MAPPING 事件字段与 `mapping_maxage` 节流、PF_KEY NAT-T 扩展 ADD/GET 回报/非法类型拒绝及配置后 IPv4 回环 NAT-T 流量、NAT keepalive 非出站/缺封装拒绝与出站状态空闲后收到单字节 0xff UDP keepalive、NETLINK_XFRM `hmac(sha512)`/AES-256 SA 属性回报与非法截断/密钥长度拒绝、PF_KEY SHA-512/AES-256 SA ADD/GET 回报与非法算法/密钥长度拒绝、`/proc` 配置 HMAC-SHA512/AES-256 与 HMAC-SHA384/AES-192 后经离线 peer 双向回显））；未实现 PF_KEY 其余消息/扩展/异步通知（LSM/身份/每套接字所有权等；NAT-T 已支持状态 `SADB_X_EXT_NAT_T_TYPE`/`SPORT`/`DPORT` 保存/回报、`SADB_X_EXT_NAT_T_OA` 解析校验与 `SADB_X_NAT_T_NEW_MAPPING` 广播；策略过期通知 `SADB_X_SPDEXPIRE` 为 MiniOS 扩展，Linux 6.12 为空实现）、NETLINK_XFRM 其余消息/边界（REPORT/MAPPING 请求返回 `EINVAL`；MIGRATE_STATE 的 `XFRMA_OFFLOAD_DEV` 等未支持属性返回 `EOPNOTSUPP`；LSM 安全上下文强制未实现（NAT-T ESP-in-UDP 基本数据面已支持，源地址/端口变更按 `mapping_maxage` 节流向 NETLINK_XFRM MAPPING 组 8 与 PF_KEY `SADB_X_NAT_T_NEW_MAPPING` 广播映射事件，并已实现出站 SA 空闲 keepalive 定时器），`XFRMA_SEC_CTX` 仅保存/校验/回报且上下文上限 64 字节；已支持 IPv4/IPv6 套接字出站 `SO_MARK` 流 mark 分类（策略/状态匹配与 TCP/UDP 重传保留；AF_UNIX/PF_KEY/NETLINK 未实现），本地 IN 与入站 SA 查询仍用 mark 0，认证解封装后的 `SET_MARK` 参与 FWD 和后续 OUT（待统一验证），未接入 netfilter；NEWSADINFO 在 Linux 中仅作为 GETSADINFO 回复类型而非请求）、SM4 等其余 IPsec 算法与密钥协商）、其他文件系统类型、其他剩余挂载选项、`unshare` 的 `CLONE_FS`/`CLONE_FILES`/`CLONE_SIGHAND` 拆分及隐含 flag 语义已覆盖（公开 clone flags 均已支持，`CLONE_VFORK` 支持 wait/事件语义）、fs-verity 内置签名的其余命名曲线（如 SM2 与二进制域曲线）、在线 CRL/OCSP 分发与其余 keyrings ABI（私钥签名和解密等） 等其余边界（已支持 `lowerdir+`/`datadir+`/`default_permissions`、`index=off/on`/`nfs_export=off/on`、`uuid=off/null/auto/on`、`xino=off/auto/on`（含溢出目录非持久 inode）、`volatile`（含工作目录清理与上层写回错误序列）、workdir/index 目录与 origin/upper 句柄 xattr、nfs_export 下常规文件/目录/符号链接索引项、持久化 overlay 文件句柄与跨挂载重挂载解码、tmpfs/overlay `name_to_handle_at`/`open_by_handle_at`、`verity=off/on/require`、SHA-256/SHA-512 fsverity 摘要生成/逐页与 mmap 校验/MiniFS 持久化/内置签名存储与读取/`FS_IOC_READ_VERITY_METADATA`/`FS_IOC_GETFLAGS`/`statx` 验证元数据与属性读取、`.fs-verity` 密钥环与通用 keyrings ABI 子集（`add_key`/`keyctl`：`keyring`/`asymmetric`/`user` 类型、自定义密钥环与特殊密钥环、权限/所有者/超时、`UPDATE`/`CHOWN`/`SETPERM`/`LINK`/`UNLINK`/`MOVE`/`SEARCH`/`READ`/`DESCRIBE`/`REVOKE`/`INVALIDATE`/`GET_SECURITY`/`SESSION_TO_PARENT`/`RESTRICT_KEYRING`/`CAPABILITIES`/`GET_PERSISTENT`/`SET_REQKEY_KEYRING`/`ASSUME_AUTHORITY`/`INSTANTIATE`/`INSTANTIATE_IOV`/`REJECT`/`NEGATE` 与 `request_key` 授权链）、PKCS#7 RSA PKCS#1 v1.5、RSA-PSS、ECDSA P-256/P-384/P-521/secp256k1/brainpoolP160r1/brainpoolP192r1/brainpoolP224r1/brainpoolP256r1/brainpoolP320r1/brainpoolP384r1/brainpoolP512r1/brainpoolP160t1/brainpoolP192t1/brainpoolP224t1/brainpoolP256t1/brainpoolP320t1/brainpoolP384t1/brainpoolP512t1/prime192v1/secp192k1/secp112r1/secp112r2/secp128r1/secp128r2/secp160k1/secp160r1/secp160r2/prime192v2/prime192v3/prime239v1/prime239v2/prime239v3/secp224r1/secp224k1（SHA-256/SHA-512）与 Ed25519 内置签名验签与打开时校验、X.509 证书链与内嵌 CRL 吊销校验、`/proc/sys/fs/verity/require_signatures`、metacopy 校验及 `require` 无 fs-verity lower 回退完整 copy-up）、seccomp 仅经典 BPF 子集且每线程最多 8 层过滤链（已实现 TSYNC/TSYNC_ESRCH/LOG/SPEC_ALLOW/NEW_LISTENER/WAIT_KILLABLE_RECV/RESTART_BEFORE_RECV flags、线程独立链、严格模式线程级终止、TRAP 的 SIGSYS 处理器/`siginfo`、默认 coredump 路径、`KILL_THREAD` 线程级终止、`KILL_*` coredump、`actions_logged` sysctl 与 LOG/KILL 审计记录、用户通知 `RECV`/`SEND`/`ID_VALID`/`SET_FLAGS`/`ADDFD`、`CONTINUE`/伪造返回值/`ENOSYS` 与每监听器 16 个待处理槽位、用户通知同步唤醒与接收前重启、ptrace 核心（`PTRACE_ATTACH`/`SEIZE`/`DETACH`、`INTERRUPT`、syscall-stop、软件单步、信号停止与多线程跟踪、`GETSIGINFO`/`SETSIGINFO`、`PEEKSIGINFO`、`GETSIGMASK`/`SETSIGMASK`、`LISTEN`（含异步组停止/继续重停）/`KILL`、`GET_SYSCALL_INFO`、`SECCOMP_GET_FILTER`/`METADATA`、`TRACEFORK`/`TRACEVFORK`/`TRACECLONE`/`TRACEEXEC`/`TRACEVFORKDONE`/`TRACEEXIT` 事件与自动跟踪子任务、旧式 exec SIGTRAP 停止、`NT_PRFPREG` FP 寄存器集、`EXITKILL` 与 `SUSPEND_SECCOMP`；`PEEKUSER`/`POKEUSER`/`GETFPREGS`/`SETFPREGS` 与 Linux RISC-V 一致返回 `EIO`）；未实现其余未列出的 ptrace 选项，filter flags 已覆盖 Linux 当前定义的全部 7 个）、真实硬件/介质故障、多写者长期无饥饿保证和 C++20 自举仍是明确的剩余边界。

开发分支已加入 [cpuset 独占 CPU 与分区根](next-progress.md#独占-cpu-与分区根待验证)和 [分区变更通知](next-progress.md#分区变更通知)。这部分等待统一验证，前面的验收结果适用于此前版本。

调度观测新增 [每线程调度统计](next-progress.md#每线程调度统计)，用于把排队等待与实际运行时间分开记录。待统一验证。

[CPU 运行时间分账](next-progress.md#cpu-运行时间分账)将 `cpu.stat` 的用户态和内核态用量逐级累计，保留已删除子组的历史。待统一验证。

[分层 CPU 配额与调度](next-progress.md#分层-cpu-配额与调度)已把祖先额度用于本核选择、当前任务续跑和跨核窃取，分别记录各级配额耗尽时间和任务等待。待统一验证。

[CPU 控制器撤销和重新委派](next-progress.md#cpu-控制器撤销和重新委派)保留核心运行时间，撤销旧控制文件并恢复调度默认值。待统一验证。

[PID 控制器重新委派](next-progress.md#pid-控制器重新委派)按现有成员恢复当前值和峰值，清除上一轮限额和拒绝事件。待统一验证。

[PID 限额事件通知](next-progress.md#pid-限额事件通知)已覆盖层级拒绝、本地拒绝和 `pids_localevents` 两种统计方式下的监听范围。待统一验证。

进程与线程新增 [I/O 计数](next-progress.md#进程和线程的-io-计数)，区分用户传输、块读取、首次写脏和脏页丢弃，待统一验证。

[向量读写](next-progress.md#向量读写)已覆盖普通文件的共享及显式偏移、管道和套接字，并接入进程 I/O 统计，待统一验证。

[向量读写的单次选项](next-progress.md#向量读写的单次选项)已接入 `preadv2`、`pwritev2`，支持文件追加策略、同步写及管道和套接字的非阻塞请求，待统一验证。

[`stat` 缺页和处理器时间](next-progress.md#stat-缺页和处理器时间)已区分线程、线程组和已收割子进程，待统一验证。

[`getrusage` 与 `wait4` 资源用量](next-progress.md#资源用量查询和等待)已共用任务计数，并接入 RSS 峰值、块 I/O 和上下文切换，待统一验证。

[`times` 进程计时](next-progress.md#times-进程计时)已接入线程组及收割用量，待统一验证。

[pidfd 与 PID 复用](next-progress.md#pidfd-与-pid-复用)覆盖创建时的描述符预留、进程收割后的事件和旧描述符隔离，待统一验证。

[多级 PID 分配与发布](next-progress.md#多级-pid-分配与发布)已将 `set_tid` 和自动选号纳入同一次任务表锁定，覆盖并发申请、待收割编号和命名空间关闭。指定编号逐级检查 `CAP_CHECKPOINT_RESTORE` 或 `CAP_SYS_ADMIN`，`setns` 同时检查调用者和目标所属的用户命名空间，待统一验证。

[通过 pidfd 切换命名空间](next-progress.md#通过-pidfd-切换命名空间)已接入八类命名空间的组合选择、权限检查和一次性切换，待统一验证。

[命名空间描述符查询](next-progress.md#命名空间描述符查询)已支持类型、父命名空间、所属用户命名空间、所有者 UID、PID/TGID 双向换算、挂载命名空间编号、挂载数量和相邻命名空间遍历，待统一验证。

八类命名空间的动态编号已统一分配。`/proc/<pid>/ns`、pidfd 查询和关联描述符共用 nsfs 文件身份，可通过 `/proc/<pid>/fd` 重新打开原空间，待统一验证。

[`waitid` 子进程事件](next-progress.md#waitid-子进程事件)可按进程、进程组或 pidfd 选择目标，支持保留事件及读取用量，待统一验证。

[子进程类别与等待线程](next-progress.md#子进程类别与等待线程)已接入 `clone` 退出信号、`wait4` 和 `waitid` 的三项扩展选择标志，待统一验证。

[`SIGCHLD` 通知](next-progress.md#sigchld-通知)已接入子进程事件、命名空间身份和处理器时间，待统一验证。

[信号发送权限](next-progress.md#信号发送权限)覆盖 `CAP_KILL`、UID、会话、进程组和 pidfd，待统一验证。

安全随机源已接入 [VirtIO RNG 和 HMAC_DRBG](next-progress.md#安全随机源)，包括周期性重新播种、`getrandom`、随机设备、`AT_RANDOM` 与 ESP-CBC 初始化向量。待统一验证。

[内存与交换分层计费](next-progress.md#内存与交换分层计费)已接入子树用量、峰值、硬上限和软限流。待统一验证。

单设备 `io.weight` 已接入 [同步块请求调度](next-progress.md#同步块请求调度)，覆盖祖先和设备权重。`io.latency` 增加 [延迟目标与反馈](next-progress.md#延迟目标与反馈)。待统一验证。

`cgroup.stat` 新增 [删除后仍被引用的组](next-progress.md#删除后仍被引用的组)的计数，待统一验证。

`/proc/<pid>/status` 增加 [命名空间身份与信号状态](next-progress.md#命名空间身份与信号状态)，待统一验证。

[进程组与会话编号](next-progress.md#进程组与会话编号)已按 PID 命名空间投影，覆盖作业控制、终端和进程视图，待统一验证。

[线程的直接子进程](next-progress.md#线程的直接子进程)已接入 `children`，覆盖工作线程退出时的子进程移交和收割前后可见性，待统一验证。

[辅助向量读写与转储](next-progress.md#辅助向量读写与转储)已支持 `PR_SET_MM_AUXV`，并统一 procfs 和 ELF 转储的终止项处理，待统一验证。

[ELF 地址与实时参数](next-progress.md#elf-地址与实时参数)已接入 `stat` 的地址字段、`cmdline`、`environ` 和 `NT_PRPSINFO`，待统一验证。

[完整映射列表](next-progress.md#完整映射列表)已支持 `maps` 按需扩容、文件身份、堆栈标记和按文件系统凭证授权，待统一验证。

[分段和汇总内存用量](next-progress.md#分段和汇总内存用量)已支持 `smaps` 和 `smaps_rollup` 的驻留、共享比例、脏页、交换与大页统计，待统一验证。

[按地址查询映射](next-progress.md#按地址查询映射)已支持 `PROCMAP_QUERY` 的权限过滤、向后枚举、映射名和 ELF 构建标识，待统一验证。

[单项调整进程地址边界](next-progress.md#单项调整进程地址边界)已支持 `PR_SET_MM` 的 11 个地址子操作，待统一验证。

[可执行文件身份与替换](next-progress.md#可执行文件身份与替换)已接入 `PR_SET_MM_EXE_FILE`、文件映射检查和 `exe` 链接重新打开，待统一验证。

[批量恢复进程布局](next-progress.md#批量恢复进程布局)已接入 `PR_SET_MM_MAP` 和 `PR_SET_MM_MAP_SIZE`。Linux 6.12 的 15 个 `PR_SET_MM` 子操作均已开发，待统一验证。

[转储文件大小上限](next-progress.md#转储文件大小上限)已接入 `RLIMIT_CORE`、`%c` 占位符、按页裁剪和管道递归保护，待统一验证。

[线程执行域与兼容标志](next-progress.md#线程执行域与兼容标志)已接入 `personality(2)`、procfs、`uname`、映射和权限变更，待统一验证。

[当前系统调用视图](next-progress.md#当前系统调用视图)已接入进程和线程目录，支持读取自身和阻塞线程的用户态寄存器快照，待统一验证。

[OOM 调整值与权限](next-progress.md#oom-调整值与权限)已接入两种文件接口、线程组共享、非线程共享地址空间传播和非特权写入下限，待统一验证。

[缺页超限组与 OOM 范围](next-progress.md#缺页超限组与-oom-范围)已按实际拒绝计费的组限制 `memory.oom.group` 作用范围，并区分超限事件和组级终止事件的来源，待统一验证。

组级 OOM 已按进程计数，并保留 `oom_score_adj=-1000` 的其他成员；显式 `cgroup.kill` 单独处理，待统一验证。

`memory.max` 已接入[缺页时的直接回收与重试](next-progress.md#缺页超限组与-oom-范围)，复用文件缓存与匿名页保护规则，待统一验证。

受保护进程缺页时可在超限范围内选择其他进程，等待额度恢复并重试原指令，重试与实际 OOM 终止分别计数，待统一验证。

密钥环已接入[通知管道与密钥变更事件](next-progress.md#通知管道与密钥变更事件)、[公钥查询与验签](next-progress.md#公钥查询与验签)和 [RSA 公钥加密](next-progress.md#rsa-公钥加密)。待统一验证。

[进程内存统计](next-progress.md#进程内存统计)已增加虚拟内存与 RSS 峰值、驻留页分类及交换用量，待统一验证。

网络已接入 [IPv4 和 IPv6 单播转发](next-progress.md#ipv4-和-ipv6-单播转发)，默认关闭。转发包先查 FWD，再查 OUT，沿用现有下一跳和邻居队列。[IPv6 组播经隧道转发](next-progress.md#ipv6-组播经隧道转发)使用单独的开关和显式源组策略。两项均待统一验证。多网卡复制和动态组播路由仍待开发。

ESP 已接入 [RFC 3686 AES-CTR](next-progress.md#esp-的-aes-ctr)、[RFC 4106 AES-GCM](next-progress.md#esp-的-aes-gcm) 和三种配置接口，待统一验证。跨算法、跨启动、跨设备和逆向流量需要独立密钥材料。

进程权限已接入 [MDWE](next-progress.md#禁止映射新增执行权限)，并按 Linux 能力编号区分 [System V IPC 与网络管理权限](next-progress.md#system-v-ipc-权限与网络管理权限)，待统一验证。

[System V 消息队列按序号复制](next-progress.md#消息队列按序号复制)已支持 `MSG_COPY`，并补齐普通接收的负类型选择，待统一验证。

[消息队列容量和使用统计](next-progress.md#消息队列容量和使用统计)已接入零容量、空消息和 `MSG_INFO` 字段，待统一验证。

[System V 信号量撤销](next-progress.md#信号量撤销的原子更新)已补齐逐操作范围检查、整组提交和显式赋值后的撤销清理，待统一验证。

[System V IPC 进程号](next-progress.md#ipc-进程号和信号量成员)已按查询者的 PID 命名空间显示，`GETPID` 逐成员记录，待统一验证。

[信号量和共享内存用量](next-progress.md#信号量和共享内存用量)已区分配额、已创建对象和实际驻留页，待统一验证。

[`/proc/sysvipc` 三类对象视图](next-progress.md#system-v-ipc-目录)已按打开文件时的命名空间生成，待统一验证。

[IPC 属主和创建者映射](next-progress.md#ipc-属主和创建者映射)已接入三类对象的状态读取与 `IPC_SET`，待统一验证。

[共享内存附加权限与指定地址替换](next-progress.md#共享内存附加权限与指定地址替换)已接入 `SHM_REMAP` 和只读 `SHM_EXEC`，待统一验证。

[`shmdt` 解除分割后的映射](next-progress.md#解除分割后的共享内存映射)已覆盖首部空洞、替换页和其他别名，待统一验证。

[`SHM_LOCK` 回收保护](next-progress.md#共享内存锁定与回收)已覆盖直接回收、后台回收和写回期间的锁定，待统一验证。

[共享内存映射生命周期](next-progress.md#共享内存映射生命周期)已覆盖命名空间切换、地址空间共享和最后映射解除时回收，待统一验证。

[`RLIMIT_MEMLOCK` 和共享内存锁定额度](next-progress.md#共享内存锁定额度)已接入用户计费、继承和进程限制视图，待统一验证。

[IPC 状态时间与相对等待](next-progress.md#ipc-状态时间与相对等待)已区分实时时钟和单调时钟，并处理超长等待，待统一验证。

`capget` 和 `capset` 已补版本探测及[按可见线程号读取能力集合](next-progress.md#按可见线程号读取能力集合)。[逐线程独立凭证](next-progress.md#逐线程独立凭证)已接入身份更新、授权、继承和进程视图，待统一验证。

`PR_SET_THP_DISABLE` 已接入[匿名透明大页缺页策略](next-progress.md#匿名透明大页缺页策略)，并补充 `/proc` 状态、共享地址空间和额度不足回退用例，待统一验证。

进程视图继续补齐[文件表、页表和转储状态](next-progress.md#文件表页表和转储状态)，包括高编号描述符枚举和每个描述符的关闭标志，待统一验证。

[/proc 进程和线程目录](next-progress.md#进程和线程目录枚举)已改用可扩展的编号快照，根目录只列线程组组长，工作线程保留直接路径访问。`self` 和 `thread-self` 分别动态链接到当前进程和调用线程，待统一验证。

[线程名称读写](next-progress.md#线程名称读写)已支持同组线程通过 `comm` 改名、按打开时的 PID 身份查找及 `status` 名称转义，待统一验证。

[已打开的进程文件](next-progress.md#已打开的进程文件)已接入稳定 PID 身份，补齐写入、短读、收割与编号复用边界，待统一验证。

[`PR_SET_IO_FLUSHER` 的回收与分配策略](next-progress.md#写回线程的缺页与回收)已接入页缓存和用户缺页，待统一验证。

[MiniFS 后台写回归属](next-progress.md#minifs-后台写回归属)已接入脏页、块调度、组统计与限速，覆盖迁组、退出、删组和写回失败重试，待统一验证。

[文件系统容量和挂载标志](next-progress.md#文件系统容量和挂载标志)已接入 `statfs` 和 `fstatfs`，覆盖配额变化、挂载状态以及延迟卸载后的旧描述符，待统一验证。

[挂载编号与文件描述符](next-progress.md#挂载编号与文件描述符)已统一 `statx`、`mountinfo`、`fdinfo` 和文件句柄的挂载身份，待统一验证。

[挂载子树枚举](next-progress.md#挂载子树枚举)已支持 `listmount` 正反向分页和按挂载命名空间编号查询，待统一验证。

[单个挂载的元数据](next-progress.md#单个挂载的元数据)已支持 `statmount` 按掩码读取挂载身份、属性、传播、路径、类型及选项，待统一验证。

[`syncfs(2)` 与 volatile 挂载](next-progress.md#文件系统同步与写回错误)已补齐按文件系统同步和独立的错误确认路径，待统一验证。

[overlayfs 符号链接和普通文件改名](next-progress.md#overlayfs-符号链接和普通文件改名)已补充跨目录移动、覆盖目标、旧名遮挡及失败回滚，待统一验证。

[overlayfs Unix 套接字节点](next-progress.md#overlayfs-套接字节点)已接入属性复制、硬链接索引及改名，待统一验证。

[overlayfs 实例 UUID](next-progress.md#overlayfs-实例-uuid)已补充旧上层与多文件系统回退、随机生成和实际挂载选项，待统一验证。

[`memory.stat` 内核页和缓存分类](next-progress.md#内核页和缓存分类)已接入分层计费与写回状态，待统一验证。

[压缩交换的用量与回退控制](next-progress.md#压缩交换的用量与回退控制)已接入 cgroup v2 的三个 `memory.zswap.*` 文件和 `memory.stat`，待统一验证。

[`memory.stat` 文件映射与透明大页](next-progress.md#文件映射与透明大页统计)已按地址空间的驻留映射分类，待统一验证。

[`memory.reclaim` 回收偏好](next-progress.md#主动回收偏好)已支持逐次指定 `swappiness`，并开放根组及委派后的命名空间根，待统一验证。

[`memory.stat` 回收与缺页事件](next-progress.md#回收与缺页事件)已区分直接回收、后台回收和显式回收，待统一验证。

[`memory.stat` 匿名页活跃度](next-progress.md#匿名页活跃度)已按反向映射跟踪老化、重新访问和换出，待统一验证。

[`memory.numa_stat` 单节点统计](next-progress.md#单节点内存统计)与 `memory.stat` 共用分层用量，待统一验证。跨节点页迁移仍待实现。

[文件缓存活跃度与锁定页](next-progress.md#文件缓存活跃度与锁定页)已接入两种统计视图和回收选页，待统一验证。

[匿名页和文件页工作集](next-progress.md#匿名页和文件页工作集)已记录再次装入、激活、恢复与淘汰记录回收，待统一验证。

[`cgroup.events` 冻结完成状态](next-progress.md#冻结完成状态)已按子树中的存活用户线程汇总，新增首次用户态入口和可中断等待的冻结检查，待统一验证。

[`cgroup.events` 变化通知](next-progress.md#cgroupevents-变化通知)已接入 epoll，区分独立打开和共享描述符，并覆盖删组撤销，待统一验证。

[线程组迁移与委派](next-progress.md#线程组迁移与委派)已按完整成员列表检查迁移来源并固定目标组，待统一验证。

[`CLONE_INTO_CGROUP` 创建与计费](next-progress.md#clone_into_cgroup-创建与计费)已将目标组校验、PID 配额、复制地址空间的计费和失败回滚接到同一创建路径，待统一验证。

[`clone3` 线程创建](next-progress.md#clone3-线程创建)支持同时取得线程 pidfd、设置 TID 和选择同一资源域下的线程化组，待统一验证。

[显式大页固定选址](next-progress.md#显式大页固定选址)已支持地址提示、替换和冲突拒绝，待统一验证。

[匿名共享大页](next-progress.md#匿名共享大页)已支持跨进程首次缺页和共享计费，[持久大页池](next-progress.md#持久大页池)支持运行时调整，待统一验证。

[hugetlbfs 文件映射](next-progress.md#hugetlbfs-文件映射)已接入共享块、私有副本和截断处理，待统一验证。

[hugetlbfs 挂载额度](next-progress.md#hugetlbfs-挂载额度)已接入 `size`、`min_size`、百分比和挂载容量查询，待统一验证。

[hugetlbfs 预分配和打洞](next-progress.md#hugetlbfs-预分配和打洞)已支持 `fallocate`，并按驻留文件块报告磁盘块数，待统一验证。

### 从哪里出发

| 已有的基础 | 下一步要跨过的边界 |
| --- | --- |
| [Linux 对照框架](linux-abi.md)（当前 43 个用例），包括信号、孤儿托管、作业组、多线程执行新程序、动态加载、SQLite WAL/多进程记录锁/读者快照/强杀回滚、外部 IPv6 NDP/DNS/UDP、RA/SLAAC、ACL（动态条目）/xattr（单值 64 KiB、MiniFS 链式块）/文件 capabilities/ambient/securebits/用户命名空间映射/overlayfs 命名空间化文件语义/多下层合并/opaque/redirect_dir/metacopy/lowerdir+/datadir+/default_permissions/index/nfs_export/uuid/xino/volatile/exportfs 句柄/挂载传播/MNT_EXPIRE/`/proc/<pid>` 视图（含 task 线程目录、动态查找重校验与 `PR_SET_VMA_ANON_NAME` 映射名称）/seccomp 过滤（每线程过滤链、TSYNC、审计、用户通知 FD/ADDFD/同步唤醒、RESTART_BEFORE_RECV 接收前信号重启）、pidfd 命名空间 ioctl 与 fdinfo 及 ptrace 核心（Yama/凭证/dumpable 权限规则、ATTACH/SEIZE/DETACH/syscall-stop/单步/信号停止/多线程跟踪、GETSIGINFO/SETSIGINFO、PEEKSIGINFO、GETSIGMASK/SETSIGMASK、LISTEN/KILL、GET_SYSCALL_INFO、SECCOMP_GET_FILTER/METADATA、TRACEFORK/TRACEVFORK/TRACECLONE/TRACEEXEC/TRACEVFORKDONE/TRACEEXIT 事件与自动跟踪子任务、旧式 exec SIGTRAP、NT_PRFPREG FP 寄存器集、EXITKILL/SUSPEND_SECCOMP）/RA 生命周期老化和来宾内 TinyCC 编译 | 外部 IPv6 公网路由/真实 DNS/通用多接口组播路由与其余 IPsec 边界（已支持源特定组播通道 join/leave 与 MLDv1 兼容报告模式，MiniOS `/proc/net/xfrm_state` 传输/隧道模式 SAD/SA 文本配置、`NETLINK_XFRM` 最小子集、策略选择器 allow/block/ipsec、64 序列抗重放、AH/ESP ESN 64 位扩展序列与 ICV、AH/ESP HMAC-SHA256/384/512 ICV（支持 96 位至摘要长度截断）与 ESP AES-128/192/256-CBC 双向处理及坏 ICV 丢弃；已补充 PF_KEY 最小子集（`AF_KEY`/`PF_KEY_V2` `SOCK_RAW`，创建需 `CAP_NET_ADMIN`，`SADB_GETSPI`/`ADD`/`UPDATE`/`DELETE`/`GET`/`DUMP`/`FLUSH` 与 `SADB_X_SPDADD`/`SPDUPDATE`/`SPDDELETE`/`SPDDELETE2`/`SPDGET`/`SPDDUMP`/`SPDFLUSH`，IPv6 传输/隧道与 IPv4 传输/隧道 AH/ESP HMAC-SHA256/384/512 / ESP AES-128/192/256-CBC SA、1 至 6 模板（transport/tunnel）策略与优先级（支持 reqid、模板端点地址与 SPI，inbound/outbound/fwd 方向，fwd 单播与 IPv6 隧道组播转发待统一验证；`SADB_X_SPDADD`/`SPDUPDATE`/`SPDGET`/`SPDDUMP`/`SPDEXPIRE`/`ACQUIRE`/`MIGRATE` 保存、回报并迁移完整模板序列），`GET`/`DUMP` 返回密钥而写操作不回传密钥，错误经 `sadb_msg_errno` 返回；`SADB_GETSPI` 与 NETLINK_XFRM `ALLOCSPI` 按请求 SPI 范围（缺省 0x100..0x0fffffff）分配未占用 SPI 并建立 LARVAL SA（GET/DUMP 可见、无密钥、数据面跳过），`SADB_UPDATE`/NETLINK_XFRM `UPDSA` 提供密钥后转为 MATURE；PF_KEY SA 支持 NAT-T 扩展 `SADB_X_EXT_NAT_T_TYPE`（仅 `UDP_ENCAP_ESPINUDP=2`）、`SADB_X_EXT_NAT_T_SPORT`/`DPORT` 与 `SADB_X_EXT_NAT_T_OA` 解析，GET/DUMP/EXPIRE 回报 TYPE/SPORT/DPORT（OA 不回传）；PF_KEY `SADB_X_MIGRATE` 解析选择器与 IPSEC 策略中 1 至 6 对旧/新 `sadb_x_ipsecrequest`（含 IPv4/IPv6 sockaddr 对、reqid 与协议/模式一致性）及可选 `SADB_X_EXT_KMADDRESS`，原子校验重复/空新地址/策略模板/状态碰撞并迁移匹配 SA 的源/目的与隧道端点（保留 SPI/密钥/计数/lifetime）同时更新策略模板端点/协议/模式，向全部 PF_KEY 套接字广播完整 `SADB_X_MIGRATE` 消息（含选择器地址、可选 KMADDRESS、IPSEC 策略扩展及全部旧/新 bundle，seq/pid 为 0），失败时按请求序列返回基础错误响应；SA 支持非零有限 lifetime（hard/soft 字节/包计数与 add/use 秒，PF_KEY 0 或最大值为无限，NETLINK_XFRM 用 `UINT64_MAX` 表示无限），GET/DUMP 返回配置与当前计数/时间，软过期广播 DYING 并保持可用一次、硬过期移除 SA 并广播 DEAD，NETLINK_XFRM 在 `XfrmUsersaInfo.lft/curlft` 报告并在组 2 广播 `XFRM_MSG_EXPIRE`（`xfrm_user_expire.hard` 区分软/硬）；SPD/策略支持非零有限 lifetime（hard/soft 字节/包计数与 add/use 秒，PF_KEY `SADB_X_SPDADD`/`SPDUPDATE` 与 NETLINK_XFRM `NEWPOLICY`/`UPDPOLICY` 保存并在 `SPDGET`/`SPDDUMP`/`GETPOLICY` 的 `lft/curlft` 回报，匹配流量统计字节/包与使用时间，软过期广播并保持策略（每 30 秒重发软提醒）、硬过期移除策略，NETLINK_XFRM 向 EXPIRE 组 2 广播 `XFRM_MSG_POLEXPIRE`（`xfrm_user_polexpire.hard` 区分软/硬并附带 `XFRMA_POLICY_TYPE` 与模板），并支持用户发送 `XFRM_MSG_POLEXPIRE` 请求模拟软/硬过期；PF_KEY 以 MiniOS 扩展 `SADB_X_SPDEXPIRE` 向全部 PF_KEY 套接字广播策略快照，硬过期后策略已移除且 `SPDGET` 返回 `ENOENT`，Linux 6.12 `af_key` 的 `key_notify_policy_expire` 为空实现）；NETLINK_XFRM 支持 `MIGRATE`（解析 1 至 6 个 `xfrm_user_migrate` bundle，原子校验重复/空新地址/策略模板/状态碰撞并对全部匹配 SA 与策略模板迁移，向 MIGRATE 组 7 广播每个 bundle 一个 `XFRMA_MIGRATE` 属性及 KMADDRESS/POLICY_TYPE）、`MIGRATE_STATE`（按 family/daddr/SPI/proto 与 `old_mark` 精确查找单个 SA，迁移到新端点/地址族/reqid/selector，支持 `UPDATE_H2H_SEL` 从新端点派生主机选择器并保留旧选择器其余字段与 `CLEAR_OFFLOAD` 空操作，保留密钥/序列/计数/lifetime；支持 `XFRMA_MARK` 更新 mark 并校验通配碰撞、`XFRMA_ENCAP` 更新或 type=0 移除（同步清除 mtimer/NAT keepalive）、`XFRMA_SET_MARK`/`XFRMA_SET_MARK_MASK`、`XFRMA_MTIMER_THRESH`（要求有效 ENCAP 且 SA_DIR 非 OUT，并作为 NAT-T 入站源地址/端口变更映射事件的节流秒数，向 NETLINK_XFRM MAPPING 组 8 广播 `xfrm_user_mapping` 并经 PF_KEY 广播 `SADB_X_NAT_T_NEW_MAPPING`）与 `XFRMA_NAT_KEEPALIVE_INTERVAL`（非零要求 ENCAP，控制出站 NAT-T SA 空闲 keepalive 间隔），向 MIGRATE 组 7 广播带实际 `new_sel`、按请求附带的 `XFRMA_MARK`、继承/更新/移除哨兵 `XFRMA_ENCAP`、`XFRMA_SET_MARK`/`SET_MARK_MASK`、`MTIMER_THRESH`/`NAT_KEEPALIVE_INTERVAL` 与 `XFRMA_SA_DIR` 的事件；`XFRMA_OFFLOAD_DEV` 等未支持属性返回 `EOPNOTSUPP`）、`GETSADINFO`/`GETSPDINFO`（固定单桶计数与 SAD/SPD 统计属性；`GETSPDINFO` 返回 IPv4/IPv6 哈希前缀阈值属性，`NEWSPDINFO` 可配置并校验阈值，默认 32/32 与 128/128）、`SETDEFAULT`/`GETDEFAULT`（配置/查询无匹配策略时的 in/out/fwd 默认动作，fwd 待统一验证）、`GETSA` DUMP 的 `XFRMA_ADDRESS_FILTER` 源/目的前缀过滤、`NEWSA`/`UPDSA`/`GETSA` 保存/回报 selector、reqid、`XFRMA_SA_DIR`、`XFRMA_MARK`（校验 `(value & mask) == value`，状态/策略精确 mark 查询与状态通配 mark 冲突检查，数据面按流 mark 与 `(flow_mark & mask) == value` 匹配，支持 IPv4/IPv6 套接字 `SO_MARK` 读写（设置需 `CAP_NET_ADMIN`，入站包 mark 固定 0））、`XFRMA_ALG_AUTH`/`XFRMA_ALG_AUTH_TRUNC` 与 `XFRMA_ALG_CRYPT`（认证支持 `hmac(sha256)`/`hmac(sha384)`/`hmac(sha512)` 且截断上限分别为 256/384/512 位、96 位起 32 位步进；ESP 加密支持 `cbc(aes)` 128/192/256 位密钥和 `rfc3686(ctr(aes))` 160/224/288 位密钥材料，`XFRMA_ALG_AEAD` 支持 `rfc4106(gcm(aes))`（CTR 和 GCM 待验证））、`XFRMA_ENCAP`（仅 `UDP_ENCAP_ESPINUDP=2`；已支持 IPv4/IPv6 ESP 传输/隧道模式 NAT-T UDP 封装与按入站 `UDP_ENCAP` 套接字解封装，并支持 UDP `UDP_ENCAP`（SOL_UDP option 100）读写）、`XFRMA_SEC_CTX`（8 字节头 + 至多 64 字节上下文，校验 `len/ctx_len`）、`XFRMA_SET_MARK`/`XFRMA_SET_MARK_MASK`（缺省 mask `0xffffffff`）、`XFRMA_MTIMER_THRESH`（要求有效 ENCAP 且 SA_DIR 非 OUT，并作为 NAT-T 源地址/端口变更映射事件的节流秒数）与 `XFRMA_NAT_KEEPALIVE_INTERVAL`（`NEWSA`/`UPDSA` 非零要求 ENCAP 且 `SA_DIR=OUT`；ESP NAT-T SA 在最近流量后达到间隔时由周期任务直接发送单字节 `0xff` UDP keepalive，源/目的地址取自 SA、端口取自 ENCAP、mark 取自 `XFRMA_SET_MARK`，流量更新最近使用时间），NAT-T 入站源地址/端口变更按 `mapping_maxage` 节流向 NETLINK_XFRM MAPPING 组 8 广播 `xfrm_user_mapping` 并经 PF_KEY 广播 `SADB_X_NAT_T_NEW_MAPPING`（均携带旧/新源地址与端口），`GETSA`/`DUMP` 回报上述完整状态属性，`EXPIRE` 事件回报 `XFRMA_MARK` 与 `XFRMA_SA_DIR`；策略 `NEWPOLICY`/`UPDPOLICY` 支持 in/out/fwd 方向（`fwd` 独立检查单播与 IPv6 隧道组播，待统一验证）并保存/回报 `XFRMA_MARK` 与 `XFRMA_SEC_CTX`（`NEWPOLICY` 已存在返回 `EEXIST`，`UPDPOLICY` 存在替换、不存在创建），selector 路径查找/删除/`POLEXPIRE` 按精确 mark 与安全上下文匹配（index 路径校验方向与 mark）并在 `GETPOLICY`/`DUMP`/`POLEXPIRE`/`ACQUIRE` 事件回报，（`GETPOLICY`/`DUMP`/`POLEXPIRE`/`MIGRATE` 同样支持 FWD 方向并在 `GETSPDINFO` 统计 `fwdcnt`/`fwdscnt`），并修正全部 Linux UAPI 消息编号；以及 `NEWAE`/`GETAE` 与 `xfrm_aevent_id`（均按精确 mark 查找并带回 `XFRMA_MARK`/`XFRMA_SA_DIR`）：GETAE 总是返回 `XFRMA_LTIME_VAL`/`XFRMA_REPLAY_VAL` 并按 flags 附带阈值，NEWAE 可更新当前 lifetime、replay 状态、阈值与 `XFRMA_SA_EXTRA_FLAGS` 并向 AEVENTS 组广播 `XFRM_AE_CU` 事件，NEWSA/UPDSA 保存阈值和额外标志；入站 replay 序列相对上次事件累计达到 `REPLAY_THRESH`（0 禁用）或事件计时达到 `ETIMER_THRESH` 秒时向 AEVENTS 组广播带 `XFRM_AE_RVAL|CR` / `XFRM_AE_LVAL|CE` 的 `XFRM_MSG_NEWAE` 事件；MiniOS `ipv6` 专属回归覆盖 SA/SP CRUD/DUMP、优先级与错误码、PF_KEY `SADB_REGISTER` 算法能力回复（3 项认证算法 SHA2-256/384/512 与 AES-CBC 128..256 位密钥、AES-CTR 160..288 位密钥材料和三种 AES-GCM 标签长度（CTR 和 GCM 待验证））与协议订阅、缺 SA 时 `SADB_ACQUIRE` 异步广播（IPv4 隧道策略模板）、PF_KEY `SADB_GETSPI` 与 NETLINK_XFRM `ALLOCSPI` LARVAL SPI 分配/升级、NETLINK_XFRM 组 1/2/5/7/8 订阅、缺 SA 时 `XFRM_MSG_ACQUIRE`、软/硬过期时 `XFRM_MSG_EXPIRE` 与 `NEWAE` 更新时 `XFRM_AE_CU` 事件广播、`NEWAE`/`GETAE`（`LTIME_VAL`/`REPLAY_VAL`/`REPLAY_THRESH`/`ETIMER_THRESH`/`SA_EXTRA_FLAGS`）、NETLINK_XFRM 单/多模板策略配置/查询（多模板数组 2 至 6 个模板的 CRUD/GET/DUMP、reqid/SPI/端点保持、更新与删除、非法长度/模板数/模式/协议/地址族错误码、双模板迁移，以及 ESP+AH 双模板 IPv4 回环数据面与缺少模板 SA 时丢弃计数）、PF_KEY/NETLINK_XFRM 的 IPv4 SA/策略配置（含 FWD 策略 CRUD/GET/DUMP/SPDINFO 计数/软硬 POLEXPIRE 事件、PF_KEY 广播方向 3 与 NETLINK_XFRM/PF_KEY FWD 策略迁移、`/proc` `fwd` 解析/格式化/删除，以及仅存在 FWD 策略时本机 IPv4/IPv6 回环仍按 SA 处理）、PF_KEY 配置后的 AH 双向实际流量、PF_KEY `SADB_X_SPDADD`/`SPDUPDATE`/`SPDGET`/`SPDDELETE` 多模板（reqid 与隧道端点地址往返、超过 6 模板与非法协议拒绝）、`/proc` 多模板 `esp,ah:tunnel` 及单模板 `ah tunnel` 解析/格式化/删除、PF_KEY `SADB_X_MIGRATE` 单/多 bundle（含 6 bundle 广播、KMADDRESS 与碰撞原子失败）隧道端点迁移与迁移后流量、PF_KEY/NETLINK_XFRM 非零有限 lifetime（hard/soft 包/字节/时间）与 `SADB_EXPIRE`/`XFRM_MSG_EXPIRE` 通知、策略 lifetime（包计数软/硬触发与 add 时间 1/2 秒软/硬过期）及 `SADB_X_SPDEXPIRE`/`XFRM_MSG_POLEXPIRE` 事件与 `XFRM_MSG_POLEXPIRE` 请求处理、NETLINK_XFRM `NEWAE`/`GETAE`（lifetime/replay/阈值/SA_EXTRA_FLAGS、AEVENTS 更新事件与 replay/事件计时阈值超限 AEVENT）、`MIGRATE` 单/多 bundle（含 6 bundle 事件上限、KMADDRESS 与碰撞原子失败）端点迁移与组 7 事件、`MIGRATE_STATE` 显式/派生选择器迁移与组 7 事件（含 `old_mark` 精确查找、`MARK`/`ENCAP`/`SET_MARK`/`SET_MARK_MASK`/`MTIMER_THRESH`/`NAT_KEEPALIVE_INTERVAL` 更新/校验与 encap type=0 移除事件）、NETLINK_XFRM `NEWSA`/`UPDSA`/`GETSA`/`DUMP`/`EXPIRE` 的 `MARK`/`ENCAP`/`SEC_CTX`/`SET_MARK`/`MTIMER_THRESH`/`NAT_KEEPALIVE_INTERVAL` 属性与精确 mark GET/DEL/GETAE/NEWAE、`NEWPOLICY`/`UPDPOLICY`/`GETPOLICY`/`DUMP`/`POLEXPIRE` 的 mark/sec_ctx 保存/回报/替换/创建与 `EEXIST`、mark 与 sec_ctx 身份区分、mark 策略不拦截未标记 IPv4 回环流量、`SO_MARK` 套接字选项读写/非法长度与已标记/未标记 IPv4 回环流量按 mark 策略放行/丢弃、Linux UAPI 消息编号与 REPORT/MAPPING EINVAL、`GETSADINFO`/`GETSPDINFO` 与 `NEWSPDINFO` IPv4/IPv6 阈值、`SETDEFAULT`/`GETDEFAULT` 默认策略与 `GETSA` DUMP 地址过滤、IPv4 回环 AH/ESP 传输与隧道实际收发及 block 丢弃、IPv4 传输/隧道与 IPv6 peer 往返 ESP NAT-T UDP 封装/解封装（含 `UDP_ENCAP` 选项读写/非法值/封装端口不向普通 UDP 套接字投递、源端口变更 MAPPING 事件字段与 `mapping_maxage` 节流、PF_KEY NAT-T 扩展 ADD/GET 回报/非法类型拒绝及配置后 IPv4 回环 NAT-T 流量、NAT keepalive 非出站/缺封装拒绝与出站状态空闲后收到单字节 0xff UDP keepalive、NETLINK_XFRM `hmac(sha512)`/AES-256 SA 属性回报与非法截断/密钥长度拒绝、PF_KEY SHA-512/AES-256 SA ADD/GET 回报与非法算法/密钥长度拒绝、`/proc` 配置 HMAC-SHA512/AES-256 与 HMAC-SHA384/AES-192 后经离线 peer 双向回显））；未实现 PF_KEY 其余消息/扩展/异步通知（LSM/身份/每套接字所有权等；NAT-T 已支持状态 `SADB_X_EXT_NAT_T_TYPE`/`SPORT`/`DPORT` 保存/回报、`SADB_X_EXT_NAT_T_OA` 解析校验与 `SADB_X_NAT_T_NEW_MAPPING` 广播；策略过期通知 `SADB_X_SPDEXPIRE` 为 MiniOS 扩展，Linux 6.12 为空实现）、NETLINK_XFRM 其余消息/边界（REPORT/MAPPING 请求返回 `EINVAL`；MIGRATE_STATE 的 `XFRMA_OFFLOAD_DEV` 等未支持属性返回 `EOPNOTSUPP`；LSM 安全上下文强制未实现（NAT-T ESP-in-UDP 基本数据面已支持，源地址/端口变更按 `mapping_maxage` 节流向 NETLINK_XFRM MAPPING 组 8 与 PF_KEY `SADB_X_NAT_T_NEW_MAPPING` 广播映射事件，并已实现出站 SA 空闲 keepalive 定时器），`XFRMA_SEC_CTX` 仅保存/校验/回报且上下文上限 64 字节；已支持 IPv4/IPv6 套接字出站 `SO_MARK` 流 mark 分类（策略/状态匹配与 TCP/UDP 重传保留；AF_UNIX/PF_KEY/NETLINK 未实现），本地 IN 与入站 SA 查询仍用 mark 0，认证解封装后的 `SET_MARK` 参与 FWD 和后续 OUT（待统一验证），未接入 netfilter；NEWSADINFO 在 Linux 中仅作为 GETSADINFO 回复类型而非请求）、SM4 等其余 IPsec 算法与密钥协商）、其他文件系统类型、其他剩余挂载选项、公开 clone flags 均已覆盖（`CLONE_SYSVSEM` 共享引用计数 SEM_UNDO 列表与 `unshare(CLONE_SYSVSEM)`、非线程 `CLONE_VM`/`CLONE_FILES`/`CLONE_FS`/`CLONE_SIGHAND`、`CLONE_CLEAR_SIGHAND` 及与 `CLONE_VFORK` 的组合已支持；`CLONE_VFORK` 支持 wait/事件语义；`CLONE_DETACHED` 旧 ABI 忽略、`CLONE_NEWTIME` 通过 clone3 表达）；`unshare` 对 `CLONE_FS`/`CLONE_FILES`/`CLONE_SIGHAND` 的拆分及隐含 flag 语义已覆盖、fs-verity 内置签名的其余命名曲线（如 SM2 与二进制域曲线）、在线 CRL/OCSP 分发与其余 keyrings ABI（私钥签名和解密等） 等其余边界（已支持 `lowerdir+`/`datadir+`/`default_permissions`、`index=off/on`/`nfs_export=off/on`、`uuid=off/null/auto/on`、`xino=off/auto/on`（含溢出目录非持久 inode）、`volatile`（含工作目录清理与上层写回错误序列）、workdir/index 目录与 origin/upper 句柄 xattr、nfs_export 下常规文件/目录/符号链接索引项、持久化 overlay 文件句柄与跨挂载重挂载解码、tmpfs/overlay `name_to_handle_at`/`open_by_handle_at`、`verity=off/on/require`、SHA-256/SHA-512 fsverity 摘要生成/逐页与 mmap 校验/MiniFS 持久化/内置签名存储与读取/`FS_IOC_READ_VERITY_METADATA`/`FS_IOC_GETFLAGS`/`statx` 验证元数据与属性读取、metacopy 校验及 `require` 无 fs-verity lower 回退完整 copy-up）、真实硬件/介质故障压力和 C++20 自举。 |
| 用户态 epoll、IPv4 套接字与 HTTP 回环服务，外部 IPv6 NDP/ICMPv6/UDP/TCP、RA/SLAAC 与离线 DNS/TCP/UDP peer，套接字索引支持编译期切换，32 条快连接加慢读者尾延迟已采样 | 外部 IPv6 公网路由、真实外网 DNS、通用多接口组播路由、其余 IPsec 标准接口/密钥协商与公网网络环境。 |
| tmpfs 和 MiniFS 同文件系统改名已通过并发读取、[MiniFS 冷恢复](services-storage-process.md)与乱序/撕裂写回模型实验 | 真实设备缓存和介质故障、跨文件系统原子保证。 |
| 具备多核调度、缺页处理、内存回收、部分容器隔离和计费 | 已分别保留 1/4/8 核 `test-scale`、调度让出分布、尾延迟和容器配额自检；真机扩展性和更多隔离负载仍需独立测量。 |

## 设计一个功能时，同时回答四个问题

| 先问什么 | 设计时写清楚 | 提交前拿出什么证据 |
| --- | --- | --- |
| 程序依赖什么行为？ | 成功结果、部分完成、失败后保留的状态，以及是否允许阻塞 | 同一输入下的内容、字节数、返回值和退出状态。涉及 Linux 兼容时，用同一份 RV64 程序在两个系统上对照。 |
| 谁拥有资源？ | 谁取得引用、何时释放、并发关闭时谁能继续完成请求 | 在分配失败、进程退出和操作取消后，检查页数、引用、等待者和文件内容。 |
| 常见操作付出什么代价？ | 每次要查几次表、复制多少数据、分配多少内存、持锁多久、唤醒谁 | 选一个程序能感受到的结果，如完成耗时，再选一两个能解释原因的计数，如遍历节点数、实际唤醒次数。 |
| 规模放大后会怎样？ | 哪些工作随数据量、对象数或 CPU 数增长。队列满了谁等待，内存用完谁得到错误。 | 同一功能至少比较一个小输入和一个能触发边界的输入。引入额外缓存或索引时也测小输入和峰值内存。 |

**取舍顺序。** 先守住数据正确、资源有界和等待能结束的条件。在这些条件相同的实现中，以常用负载的实测结果做选择。读者得到的数据少了、同步次数少了或错误请求被丢弃了，都不能记作性能提升。若收益落在测量波动内，优先保留较容易解释和维护的实现。

## 第一个功能实验 · 让一条管道真正工作

在两个系统的测试镜像里都准备好下列三个命令的可执行入口，再准备文本文件 `/tmp/colors`。三行依次为 `red`、`blue`、`red`，每行末尾都有换行。目标是在 BusyBox Shell 中执行下面的命令。完整脚本还检查标准错误并读回结果。

```sh
/bin/cat /tmp/colors | /bin/grep red | /bin/wc -l > /tmp/count
```

`|` 把左侧程序的标准输出接到右侧程序的标准输入。`grep` 保留含有 `red` 的两行，`wc -l` 统计换行数，`>` 把结果写入文件。第一轮用绝对路径，避免把当前工作目录和命令搜索路径的问题混进来。

| 步骤 | 本步只增加什么 | 如何判断做对了 |
| --- | --- | --- |
| 1 | 用一个小型静态程序测试一根管道的两个端点。文件描述符就是进程用来指代这些端点的整数。 | 写端写入已知字节，读端收到相同字节。复制写端后关掉其中一个，读端仍能收到数据。最后一个写端关闭且数据读完后，读操作返回 0。 |
| 2 | 让两个进程继承描述符，分别负责读和写。 | 输入超过管道容量时，读写双方仍能取得进展。父进程关掉不用的端点，退出后没有多余引用。 |
| 3 | 让子进程装入外部程序，父进程等待并读取退出状态。 | 正常退出、程序不存在和提前关闭读端三种情况都能结束。逐一核对返回值、已传输的字节和资源回收。 |
| 4 | 用同一份静态 BusyBox 和相同输入在两个内核上运行整条命令。 | 结果文件表示数字 2。与 Linux 对照标准输出、错误输出、退出状态和文件内容。确认执行了外部程序，排除只走 Shell 内建命令的情况。 |

**这个实验最值得追问的是谁还持有写端。** 即使写数据的子进程已经退出，只要父进程还持有一个写端，读端就可能一直等不到文件结束。这个现象把第 04 课的阻塞唤醒、第 05 课的进程、第 06 课的文件对象和第 08 课的管道连在了一起。

继续扩展目标程序时，先记录程序实际发出的系统调用，再对照 MiniOS 的[兼容层](../kernel/src/proc/linux_abi.cpp)、[描述符表](../kernel/src/fs/fd_table.cpp)和[管道](../kernel/src/fs/pipe.cpp)。是否需要补充某个调用或参数，以实际运行路径为准。

### 接口先统一，普通文件和管道各自处理读写规则

[Linux 兼容进程](../kernel/src/proc/linux_io.cpp)已经把 0、1、2 初始化成真实表项，初始输入为 EOF，输出和错误写到控制台。重定向时替换表项。原生教学 Shell 仍保留失败时丢弃暂存输出的约定。两套入口复用 `FdTable`、`File` 和 `FileOps`，各自处理参数格式和错误码。

| 操作 | 必须守住的行为 | 第一版如何控制成本 |
| --- | --- | --- |
| 查找、复制和关闭 | 编号可以复用。已经开始的操作仍引用原对象。复制的描述符共享打开文件和偏移，执行新程序时的关闭标志属于单个表项。 | 每次系统调用固定一次对象，沿用 [acquire 和 dup2](../kernel/src/fs/fd_table.cpp) 的引用规则。把可能阻塞的管道等待放在表锁外。 |
| 普通文件和流读取 | 普通文件要维护共享偏移。管道已经取出的数据不能靠修改偏移放回去。 | 分开处理可定位文件和流。沿用[原生流读取](../kernel/src/proc/file_calls.cpp)先准备用户目标内存的思路，额外验证另一线程同时解除映射时的行为。 |
| 多个写者竞争 | 总长度不超过 4 KiB 的一次管道写入必须保持连续。管道仍是字节流，一次读取可以只取走一部分。 | 小请求保留完整长度，先准备好数据，再一次提交到管道。大请求按有界分块传输，写满时等待，记录已经完成的字节数。 |

普通文件的 `output_buffer` 用 512 字节暂存。如果管道也沿用这个循环，一次 4,096 字节的写入可能变成 8 次提交，其他写者就有机会插入。管道现在用线程独占的一页暂存空间收集小请求的所有片段，首次写入时申请，执行新程序或退出时归还。读端借用环形缓冲区的连续前缀，成功复制给用户后才推进读指针。接口对照见 [pipe(7)](https://man7.org/linux/man-pages/man7/pipe.7.html)、[writev(2)](https://man7.org/linux/man-pages/man2/writev.2.html) 和 [dup(2)](https://man7.org/linux/man-pages/man2/dup.2.html)。

### 管道怎么验收

[当前管道](../kernel/src/fs/pipe.cpp)的数据区为 16 页，共 64 KiB。**4 KiB 决定小写入是否允许交错，64 KiB 决定管道能积压多少数据。** 按现在的分配方法，三条命令同时使用两根管道，仅数据区就要 128 KiB。调大缓冲区会增加每条并发管道的内存成本。

| 场景 | 正确性检查 | 要测的代价 |
| --- | --- | --- |
| 两个写者分别发送带序号的记录，每次 512、513、4,096 或 4,097 字节 | 读端按实际字节流重组。前 3 组检查记录不交错，包括跨多个片段的 `writev`。最后一组允许交错，仍要验证各写者的字节次序和总量。 | 每次调用的后端提交次数、暂存页峰值和完成时间。 |
| 一写一读先传 1 KiB，再传 8 MiB。另做慢读端测试。 | 分别检查数据逐字节一致、写满后能恢复、最后一个写端关闭后能读到文件结束。用同步点控制慢读者，避免靠睡眠猜测时序。 | 小请求完成时间、大传输的有效字节数每秒、每 MiB 阻塞和唤醒次数。 |
| 提前关闭、取消、描述符复用和分配失败 | 检查已经传输的字节、错误结果、资源归还和等待者退出。 | 失败路径释放资源所需时间，同时记录失败次数。 |

管道自身的测量在两个进程准备好以后开始。整条 BusyBox 命令另计从启动到全部子进程回收的耗时。如果瓶颈来自启动程序，优先看装载和创建进程的开销。如果时间花在管道锁内逐字节搬运，才比较按环形缓冲区边界分段复制。如果大量任务被唤醒却没有传输数据，再研究唤醒策略。

## 第一个性能实验 · 插入相同的地址，改变顺序

下面是改动前的基线。使用 4 核、128 MiB 的 QEMU，分别从低到高和从高到低创建同一批互不相邻的虚拟内存区域。每种顺序正式测 8 次，取整批插入时间的中位数。

| 区域数 | 从高到低 | 从低到高 | 升序耗时 / 降序耗时 |
| ---: | ---: | ---: | ---: |
| 64 | 0.281 ms | 0.306 ms | 1.09 倍 |
| 1,024 | 0.426 ms | 2.011 ms | 4.72 倍 |
| 16,384 | 6.959 ms | 675.447 ms | 97.06 倍 |

两组都通过功能检查。当时的代码每次从链表头寻找插入位置，降序恰好可以提前停止，升序却会重复走过已有节点。详见[四个地址的手算、原始数据和复现命令](vma-insertion-order.md)。

**实现后的对照。** 地址落在两端时保留直接定位。出现中间插入或第一次查询时，利用原有节点建索引。插入后更新受影响的路径。拆分和删除后按需重建。见[最终测量和剩余代价](pipeline-results.md)。

## 九个方向怎样同时验收功能和性能

表里列的是候选实验。每次只挑一行里的一个场景，先说清楚比较哪两种方案、保持什么不变。

| 方向 | 先讨论的设计 | 功能验收 | 性能对照 |
| --- | --- | --- | --- |
| 进程、线程与信号 | 创建、执行、等待、信号中断分别影响哪些线程和共享资源？随后扩展到进程组、会话和作业控制。 | 子进程提前退出也能回收，整组只回收一次。阻塞时收到信号能保留已传输的进度。 | 固定子程序，改变父进程的已映射页数。记录创建到子进程第一次运行的耗时、复制的页数，以及唤醒到重新运行的时间。 |
| 描述符与异步 I/O | 管道、套接字、epoll 和 io_uring 如何共享关闭、就绪与取消规则？ | 编号被复用后旧请求仍对应原对象。完成队列满后可以恢复，一次请求只交付一次结果。 | 相同总字节数分别逐条和成批提交，比较每秒完成量、单项等待时间及在途内存峰值。 |
| 路径、VFS 与持久化 | 工作目录、相对路径和符号链接先在 VFS 定义。原子改名先做 tmpfs，再落实 MiniFS 事务。 | 并发读者能打开旧版或新版。注入写入失败后重启，核对名字、内容和可用空间。 | 相同同步保证下比较同目录和不同目录并发。记录锁等待、每次提交写入的块数和同步耗时。 |
| Linux 程序加载与用户环境 | 文件映射、ELF 解释器、共享库和最小根文件系统怎样配合？ | 同一动态程序在两个系统上输出一致。解释器缺失时，执行失败且调用方仍可处理错误。 | 测同一程序首次与重复启动，到第一条用户输出前的时间、缺页数和驻留页数。 |
| 网络与用户态服务 | 先开放 TCP、UDP 和 epoll，运行回环服务。随后讨论用户态 HTTP、DNS、IPv6 和拥塞控制。 | 慢客户端不会卡住其他连接。断开后，缓冲区按协议状态释放。 | 固定请求大小与到达速率，加入一个慢读者。观察其他连接的尾延迟、超时数和每连接内存。 |
| 身份、权限与容器 | 先定义用户、组和文件权限，再讨论命名空间和分层资源计费。 | 两个用户访问同一文件各自得到预期结果。一组耗尽额度后另一组仍能完成请求。 | 固定受测组的请求量，比较独占运行与邻组施压时的等待时间、峰值内存和退出后仍计费的资源。 |
| 内存管理与回收 | 哪种映射变化或内存压力让程序停顿？优先改索引、分配器还是回收策略？ | 检查地址、空洞、权限、共享页内容和换入数据。分配失败时保留原映射。 | 交替执行映射、缺页和解除映射，记录扫描节点数、重建次数、分配延迟和额外页数。 |
| 多核调度与同步 | 等待来自共享锁、运行队列还是 I/O？根据证据选择拆锁、每核缓存或负载均衡。 | 任务都能前进，操作无丢失、重复或重复释放。 | 固定总工作量，分别用 1、4、8 核测完成时间、锁等待和任务迁移。再按每核相同工作量测总吞吐，分开报告。 |
| 可观测性与长期运行 | 失败时最少保留哪些证据？如何控制记录成本？ | 固定输入和故障点可重放。反复启动、退出后能区分缓存与未释放引用。 | 对比关闭记录、只计数和完整跟踪三种模式，记录跟踪开销、丢失记录数和资源随轮次的变化。 |

### 什么时候值得改架构

1. **先确定比较条件。** 新功能可先做最小正确版本作为基线。已有功能以固定提交为基线。记录输入、核心数、可用内存、构建参数、冷启动或热缓存状态，计时区间内不打印串口日志。Linux 用来核对可见行为，MiniOS 的前后版本用来判断改动收益。
2. **先用确定性检查守住底线。** 内容错、引用泄漏、漏唤醒和失败后破坏旧状态都阻止合入。对确定的输入，回归测试还可以直接检查遍历次数、额外分配页数或队列上限。计数器尽量按任务或 CPU 分开，结束后汇总。
3. **用重复测量决定性能取舍。** 先重复跑同一版本了解自然波动，再交替跑旧版与候选版。预先选定主指标和允许付出的代价，例如降低大规模插入耗时，同时限制每个区域新增的字节数。报告每轮结果和中位数。若关注 p99（约 99% 的请求在此时间内完成），采集足量的逐请求样本，另报错误、超时和丢弃数。
4. **不让代价消失在平均值里。** 例如比较 MiniFS 时，缓存写入返回、文件同步完成、重启后目录项仍在是三种不同的保证。分别测量和验证。若吞吐改善伴随内存或尾延迟明显增加，列出两组数字再决定。先积累可重复数据，再按场景定时延阈值。QEMU 的时间结果用于筛选候选方案，真机扩展性另行验证。

## 哪些工作可以同时推进

- **第一轮已完成**静态程序、Shell 管道、VMA 实验和 Linux 对照。后续改动继续跑同一批用例。
- **第二轮已验证**用户态 HTTP 慢读者、同文件系统改名与 MiniFS 日志重放、信号与进程组。后续继续保留单桶索引作为多核对照。
- **第三轮**再把文件映射、动态加载、最小根文件系统和用户身份合在一起，验证从开机到启动用户服务的全过程。权限和隔离的基本规则要在设计接口时提前讨论。
- **贯穿各轮**保留内存、多核和故障测试。先取得可重复的基线，再决定数据结构和锁粒度。若学习重心转向内核机制，可以把内存回收或调度实验提前，应用兼容性继续作为对照。

### 真实应用如何逐步加难度

| 候选目标 | 打算用它验证什么 | 暂时不能据此推出什么 |
| --- | --- | --- |
| 静态 BusyBox 管道 | 进程、描述符和程序执行可以组合 | 任意 Shell 脚本和作业控制都兼容 |
| 用户态 HTTP 服务 | 标准套接字、并发连接和错误处理 | 已经覆盖公网环境和全部网络协议 |
| SQLite WAL 建表、提交、多进程写入和重建共享内存恢复 | 普通文件读写、定位、同步、记录锁和运行库支持 | 已验证事务中途强杀、块层写失败/乱序/撕裂的跨重启恢复，以及 `test-sqlite-stress` 双进程连续 8,192 轮强制锁冲突和[三个进程自由竞争 8,192 次提交](next-progress.md#sqlite-三个写者自由竞争)。仍需验证真实硬件掉电及介质故障，有限样本不能保证长期无饥饿 |
| 来宾内编译并运行小型 C 程序 | 编译器、汇编器、链接器、头文件与运行库能协作 | 已能在来宾内构建整个 MiniOS，完整自举另设验收 |

存储故障验收还包括 [QEMU 块设备错误对照](next-progress.md#virtio-块设备错误对照)：按扇区注入一次或持续读错、一次写错，交叉核对设备失败次数、驱动返回值和关机后的镜像内容。真实介质仍需另测。

## 如果先从内存管理切入

沿用第 02 课已经认识的 4 KiB 物理页。让一个程序申请连续 8 MiB 的匿名虚拟内存，只写第一、中间和最后一页。8 MiB 一共有 2,048 个虚拟页，实际写入只涉及 3 个数据页。分别在申请后、写入后、解除映射后查看数据页和页表页的变化。页表本身也占内存，不能直接用整机空闲页数之差当作程序的数据页数。

第一轮先解释这三次写入如何触发分配和回收。下一轮加入内存压力，让页面被换出后再读回，最后才讨论更换回收算法。这个实验可以与 Shell 管道独立推进。

## 下一次讨论

1. 回环服务先支持阻塞式读写，再加并发连接。分别测空闲开销、短请求延迟和大响应吞吐。
2. 原子改名先定义同目录替换与失败时的可见结果，随后讨论 MiniFS 的日志提交与断电恢复。
3. 进程方向先约定父进程提前退出时谁接管子进程，以及阻塞系统调用遇到信号后的返回值。

每次讨论结束，留下一条可执行的决定。写出要支持的程序、必须保留的行为、这次只改哪个环节、用什么输入比较，以及什么结果会让我们放弃候选方案。

---

[现有路线图](roadmap.md) · [Linux 对照实验](linux-abi.md) · [容量和边界](limits.md) · [最近一轮验收记录](storage-consistency.md)
