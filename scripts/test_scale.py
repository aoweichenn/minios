#!/usr/bin/env python3
"""交替启动两种套接字索引。时间只用于比较，正确性和查找工作量作为验收门槛。"""

import argparse
import os
import re
import statistics
import subprocess
from pathlib import Path

from ipv6_peer import Peer
from test_linux import MINIOS_TEST_LINUX_CASE_LIST

MINIOS_TEST_SCALE_ROUTE_SEARCH_TOLERANCE = 16


def sample(text, tag, case):
    prefix = f"[{tag}] {case} "
    rows = [line for line in text.splitlines() if line.startswith(prefix)]
    if len(rows) != 1:
        raise RuntimeError(f"缺失或重复的样本 {prefix}")
    return {k: int(v) for k, v in re.findall(r"(\w+)=(\d+)", rows[0])}


def boot(root, backend, cpus, run):
    kernel = root / backend / "linux/kernel.elf"
    log = root / f"{backend}-{cpus}-{run}.log"
    with Peer(ipv4=False) as peer:
        command = [os.environ.get("QEMU") or "qemu-system-riscv64", "-machine", "virt", "-bios", "default",
                   "-nographic", "-smp", str(cpus), "-m", "128M", "-kernel", kernel,
                   "-netdev", "user,id=net0,ipv6=off",
                   "-netdev", f"socket,id=net1,udp=127.0.0.1:{peer.port},localaddr=127.0.0.1:0",
                   "-netdev", "hubport,id=hub0,hubid=0",
                   "-netdev", "hubport,id=hub1,hubid=0,netdev=net0",
                   "-netdev", "hubport,id=hub2,hubid=0,netdev=net1",
                   "-device", "virtio-net-device,netdev=hub0", "-device", "virtio-rng-device"]
        with log.open("wb") as output:
            subprocess.run(command, stdout=output, stderr=subprocess.STDOUT, timeout=60, check=True)
    text = log.read_text(errors="replace")
    if f"Online CPUs: {cpus} / {cpus} " not in text or "self-checks PASSED!" not in text:
        raise RuntimeError(f"启动或自检失败，见 {log}")
    expected = [(key, line + "\n", str(status)) for key, _, line, status in MINIOS_TEST_LINUX_CASE_LIST]
    actual = re.findall(r"^\[abi\] begin (\w+)\n(.*?)^\[abi\] exit (-?\d+)$", text, re.M | re.S)
    if actual != expected:
        raise RuntimeError(f"实验程序输出或退出码不匹配，见 {log}")
    spread = sample(text, "sched-perf", "spread")
    if spread["calls"] != 4096 or not min(2, cpus) <= spread["cpus"] <= cpus:
        raise RuntimeError(f"负载分布记录异常 {spread}，见 {log}")
    index = sample(text, "socket-perf", "routes")
    expected = 1 if backend == "serial" else 128
    minimum_searches = 256 + 8 * 1024
    if index["buckets"] != expected:
        raise RuntimeError(f"索引配置异常 {index}，见 {log}")
    if index["searches"] < minimum_searches:
        raise RuntimeError(f"路由查找次数不足 {index}，见 {log}")
    if index["searches"] > minimum_searches + MINIOS_TEST_SCALE_ROUTE_SEARCH_TOLERANCE:
        raise RuntimeError(f"路由查找次数异常 {index}，见 {log}")
    # QEMU virt 时间基准为 10 MHz。总时间包含进程创建、端口绑定、校验和退出。
    times = {case + "_ms": sample(text, "abi-perf", case)["total"] / 10000
             for case in ("routes", "http", "bulk", "spread")}
    return {**index, **spread, **times}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("root", type=Path)
    parser.add_argument("--rounds", type=int, default=5)
    args = parser.parse_args()
    if args.rounds < 1:
        parser.error("至少需要一轮")
    for cpus in (1, 4, 8):
        samples = {"serial": [], "sharded": []}
        for run in range(args.rounds + 1):
            order = list(samples)
            if run % 2:
                order.reverse()
            for backend in order:
                result = boot(args.root, backend, cpus, run)
                if run:
                    samples[backend].append(result)
        for name, rows in samples.items():
            medians = {key: statistics.median(row[key] for row in rows) for key in rows[0]}
            print(f"[scale] {cpus} CPUs {name} {medians}", flush=True)
        for before, after in zip(samples["serial"], samples["sharded"]):
            if not 8192 <= after["probes"] < before["probes"] // 10:
                raise RuntimeError(f"分桶查找工作量异常 {before} {after}")


if __name__ == "__main__":
    main()
