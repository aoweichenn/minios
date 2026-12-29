"""在 QEMU 中访问本机回环服务，核对正文、头部边界和拒绝超长响应时的原文件。"""
import os
from pathlib import Path
import re
import selectors
import socketserver
import subprocess
import sys
import tempfile
import threading
import time

from disk import create_disk
from qemu_test import qemu_command


class Response(socketserver.BaseRequestHandler):
    def handle(self):
        self.request.settimeout(5)
        request = self.request.makefile("rb")
        first = request.readline(1024)
        for line in request:
            if line == b"\r\n":
                break
        width, mode = first.split()[1].lstrip(b"/").split(b"-")
        header_bytes = int(width)
        body = b"check-body12"
        if mode == b"chunked":
            framing = b"Transfer-Encoding: chunked"
            encoded = b"6\r\ncheck-\r\n6\r\nbody12\r\n0\r\n\r\n"
        elif mode == b"conflict":
            framing = b"Transfer-Encoding: chunked\r\nContent-Length: 12"
            encoded = body
        else:
            framing = b"Content-Length: 12"
            encoded = body[:4] if mode == b"short" else body
        prefix = b"HTTP/1.1 200 OK\r\n" + framing + b"\r\nConnection: close\r\nX-Test: "
        header = prefix + b"a" * (header_bytes - len(prefix) - 4) + b"\r\n\r\n"
        assert len(header) == header_bytes
        self.request.sendall(header + encoded)


def prompt(vm, events):
    data = bytearray()
    deadline = time.monotonic() + 30
    while b"root@minios" not in data:
        if not events.select(max(0, deadline - time.monotonic())):
            raise TimeoutError(data[-280:])
        chunk = os.read(vm.stdout.fileno(), 4096)
        if not chunk:
            raise RuntimeError(data[-280:])
        data.extend(chunk)
    return bytes(data)


def check_shell(vm, events, port):
    def run(line):
        vm.stdin.write((line + "\r").encode())
        vm.stdin.flush()
        return prompt(vm, events)

    prompt(vm, events)
    failed = 0
    for mode in ("plain", "chunked"):
        for width in (96, 2046, 2047, 2048, 2049):
            run("echo previous > /tmp/answer")
            log = run(f"curl -o /tmp/answer http://10.0.2.2:{port}/{width}-{mode}")
            readback = run("cat /tmp/answer")
            if width <= 2048:
                ok = b"Saved 12 body bytes" in log and b"check-body12" in readback
            else:
                ok = b"incomplete or oversized HTTP header" in log and b"previous" in readback
            count = re.search(rb"Saved (\d+) body bytes", log)
            count = int(count[1]) if count else None
            print(mode, width, "PASS" if ok else "FAIL", "reported", count,
                  "body", b"check-body12" in readback, "original", b"previous" in readback, flush=True)
            failed += int(not ok)
    for mode in ("short", "conflict"):
        run("echo previous > /tmp/answer")
        log = run(f"curl -o /tmp/answer http://10.0.2.2:{port}/160-{mode}")
        if mode == "short":
            ok = b"incomplete body" in log and b"Saved " not in log
        else:
            original = run("cat /tmp/answer")
            ok = b"invalid framing" in log and b"previous" in original
        print(mode, "PASS" if ok else "FAIL", flush=True)
        failed += int(not ok)

    for command, expected in (("httpd 8088", b"Listening on http://127.0.0.1:8088/"),
                              ("httpd 8088", b"Already running on http://127.0.0.1:8088/"),
                              ("curl http://127.0.0.1:8088/df", b"minifs v"),
                              ("curl -I http://127.0.0.1:8088/", b"HTTP/1.1 200 OK"),
                              ("curl http://127.0.0.1:8088/", b"Hello from minios")):
        log = run(command)
        ok = expected in log and b"failed" not in log
        if "-I" in command and b"Hello from minios" in log:
            ok = False
        print(command, "PASS" if ok else "FAIL", "" if ok else repr(log[-240:]), flush=True)
        failed += int(not ok)
    return failed


def main():
    with tempfile.TemporaryDirectory() as tmp, socketserver.TCPServer(("127.0.0.1", 0), Response) as http:
        disk = Path(tmp) / "probe.img"
        create_disk(disk)
        command = qemu_command(Path(sys.argv[1]), disk)
        worker = threading.Thread(target=http.serve_forever, daemon=True)
        worker.start()
        try:
            with subprocess.Popen(command, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                                  stderr=subprocess.STDOUT) as vm, selectors.DefaultSelector() as events:
                try:
                    events.register(vm.stdout, selectors.EVENT_READ)
                    failed = check_shell(vm, events, http.server_address[1])
                    vm.communicate(b"poweroff\r", timeout=15)
                    if vm.returncode:
                        raise RuntimeError(vm.returncode)
                finally:
                    if vm.poll() is None:
                        vm.kill()
        finally:
            http.shutdown()
            worker.join()
    if failed:
        sys.exit(f"[FAIL] {failed} 个 HTTP 检查失败")
    print("[OK] HTTP body, chunked transfer, header capacity and original file")


if __name__ == "__main__":
    sys.exit(main())
