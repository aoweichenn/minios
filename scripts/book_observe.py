#!/usr/bin/env python3
"""Chapter 18. Fixed-buffer I/O and tracepoint experiments for lesson-19."""
import argparse
from book_labs import MINIOS_BOOK_LABS_ROOT_DIR, check, run
from book_machine import MINIOS_BOOK_MACHINE_ELF_PATH, replace, snapshot
from book_terminal import MINIOS_BOOK_TERMINAL_QEMU_ARGS, build

MINIOS_BOOK_OBSERVE_LAB_DIR = MINIOS_BOOK_LABS_ROOT_DIR / "docs/labs/observability"


def baseline():
    for number in ("19", "20"):
        with snapshot(number) as d:
            log = run(d,"make","-j4","test-all")
            for pat in (r"\[topic-d\] D2 .*PASS",r"\[topic-d\] D3 .*PASS",
                        r"\[ALL PASS\] .*0 \.\. 9.*"):
                print(number,check(log,pat).group())


def serial():
    from book_exec import play
    with snapshot("19") as d:
        histogram = r"Mini-eBPF Map buckets: b0=4 b1=3 b2=5 b3=0"
        play(d,[("bpf",[histogram]),("cat /proc/meminfo",[r"MemTotal"]),
                ("bpf",[histogram])])


def experiment(case):
    with snapshot("19") as d:
        main = d / "kernel/init/kmain.cpp"
        text = main.read_text()
        main.write_text('extern "C" void observation();\n' + text[:text.index("    sched::run_selftests();")] +
                        "    fs::init();\n    observation();\n    sbi::shutdown();\n}\n")
        prepare(d,case)
        with (d / "kernel/io/io_uring.cpp").open("a") as source:
            for name in ("common",case):
                source.write("\n" + (MINIOS_BOOK_OBSERVE_LAB_DIR/(name+".hpp")).read_text() + "\n")
            source.write(r'''
extern "C" void observation() {
    arch::IrqGuard irq;
    io::probe();
    kprintf("[obs] done\n");
}
''')
        build(d)
        with (d / "private.img").open("xb") as f:
            f.truncate(4<<20)
        log = run(d,*MINIOS_BOOK_TERMINAL_QEMU_ARGS,"-smp","1","-nic","none","-kernel",MINIOS_BOOK_MACHINE_ELF_PATH,
                  "-drive","file=private.img,if=none,format=raw,id=hd",
                  "-device","virtio-blk-device,drive=hd")
        check(log,r"\[obs\] done")
        for line in log.splitlines():
            if line.startswith("[obs]"):
                print(line)
        for pattern in MINIOS_BOOK_OBSERVE_TEST_CASES[case]:
            check(log,pattern)
        verify(case, log)


def prepare(d,case):
    path = d / "kernel/bpf/minibpf.cpp"
    if case == "boundary":
        replace(path, "namespace bpf {", '''static u64 context;
extern "C" u64 context_value() { return context; }
namespace bpf {''')
        replace(path, "    exec(slot.insns,", "    context=ctx_value;\n    exec(slot.insns,")
    if case == "admitted":
        replace(path, "namespace bpf {", 'extern "C" void book_pause();\nnamespace bpf {')
        replace(path, "    slot.hits.fetch_add", "    book_pause();\n    slot.hits.fetch_add")


def verify(case, log):
    if case == "bins":
        row = check(log, r"live=128 total=128 bins=(\d+)/(\d+)/(\d+)/(\d+)")
        if sum(map(int,row.groups())) != 128:
            raise SystemExit("histogram total")
    if case == "boundary":
        row = check(log, r"inner=(\d+) ctx=(\d+) outer=(\d+)")
        inner,measured,outer = map(int,row.groups())
        if not 1000 <= inner <= measured <= outer:
            raise SystemExit("interval nesting")


MINIOS_BOOK_OBSERVE_TEST_CASES = {
    "layout": ["sqe=56 cqe=24 fixed=16 ring=2944 insn=16",
               "sq=200 cq=1992 buffers=2760 count=2888"],
    "subrange": ["processed=1 result=5 text=\\.\\.\\+CDEFG\\+\\.\\. pos=7"],
    "borrow": ["data=12x45 original=1 len=5 free_delta=0 refs=1/1"],
    "registers": ["zero=0 nine=0 eight=1 results=1/-1 last=C shrink=1 old=-1"],
    "partial": ["accepted=0 count=2 old=aaaa/CDbb candidate=ABcc"],
    "swap": ["early=0 old=----- new=CDEFG res=5",
             "early=1 old=CDEFG new=\\.\\.\\.\\.\\. res=5"],
    "alias": ["first=4 second=4 merged=\\.ABGHIJ\\."],
    "clip": ["results=3/1/1/0/0/3 cursor=12 final=\\.JKL\\."],
    "cancel": ["split=0 results=-1/-125/-125/1 events=1 text=N\\.\\.\\.\\.",
               "split=1 results=-1/4/1/1 events=3 text=NBCD\\."],
    "polling": ["waiting head=1 ready=0 hits=0",
                "entered=0 old=AB--- new=CD\\.\\.\\. hits=2"],
    "lifetime": ["queued=2 remaining=1 after=1 text=CDEFG"],
    "staged": ["old=ABaa/CDbb candidate=cccc update=0/0/1 count=1 cleared=1"],
    "matrix": ["reads=1360 full=420 zero=352 clipped=420 eof_short=168"],
    "spanning": ["spans=2 pages_delta=0 result=7 guard=\\.DEFGHIJ\\."],
    "overwrite": ["before=ABCDE ready=2 first=5 now=IJCDE second=2"],
    "backlog": ["head=33 cq_tail=32 cq_ready=32 hits=1 bytes=CDEFG",
                "resumed tail=33 result=5"],
    "transfer": ["bytes=8195 reads=135 writes=135 last=21 hits=135"],
    "coverage": ["null=-1 ok=14 eof=0 empty=0 error=-7 direct=1 hits=4 map=4"],
    "events": ["switched=1 live=1/0/0",
               "manual=1/1/1 buckets=1/1/1"],
    "epochs": ["detached=2 a=2 b=0",
               "replaced=1 a=2 b=1",
               "cleared=2 a=0 b=1"],
    "bins": ["n=12 bins=2/2/2/6",
             "live=128 total=128"],
    "collision": ["events=1/2 key10=3 key74=0"],
    "filter": ["calls=7 increments=8"],
    "boundary": ["hits=1"],
    "admitted": ["detached hits=0 bucket=0",
                 "finished hits=1 bucket=1 pos=2"],
}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    cases = ["baseline","serial",*MINIOS_BOOK_OBSERVE_TEST_CASES]
    parser.add_argument("case",nargs="?",choices=["all",*cases],default="all")
    chosen = parser.parse_args().case
    for name in cases if chosen=="all" else [chosen]:
        print("---", name, "---", flush=True)
        if name=="baseline":
            baseline()
        elif name=="serial":
            serial()
        else:
            experiment(name)


if __name__ == "__main__":
    main()
