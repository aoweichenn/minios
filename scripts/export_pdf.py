#!/usr/bin/env python3
"""
Export minios 22-part teaching curriculum (docs/lessons/*.md) into a
publication-grade PDF with PingFang SC Chinese typography, Pygments syntax
highlighting, rendered Mermaid SVG diagrams, cover page, and Table of Contents.
"""

import glob
import html
import os
import re
import subprocess
import sys
import tempfile
from pathlib import Path

from markdown_it import MarkdownIt
from pygments import highlight
from pygments.formatters import HtmlFormatter
from pygments.lexers import TextLexer, get_lexer_by_name

MINIOS_BOOK_EXPORT_PDF_ROOT_DIR = Path(__file__).resolve().parent.parent
MINIOS_BOOK_EXPORT_PDF_LESSONS_DIR = MINIOS_BOOK_EXPORT_PDF_ROOT_DIR / "docs" / "lessons"
MINIOS_BOOK_EXPORT_PDF_OUTPUT_PATH = MINIOS_BOOK_EXPORT_PDF_ROOT_DIR / "docs" / "minios-curriculum.pdf"
MINIOS_BOOK_EXPORT_PDF_CHROME_PATH = "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome"

MINIOS_BOOK_EXPORT_PDF_LEXER_MAP = {
    "cpp": "cpp",
    "c++": "cpp",
    "c": "c",
    "asm": "gas",
    "s": "gas",
    "riscv": "gas",
    "bash": "bash",
    "sh": "bash",
    "shell": "bash",
    "makefile": "makefile",
    "make": "makefile",
    "python": "python",
    "py": "python",
    "gdb": "gdb",
    "ld": "text",
    "text": "text",
    "yaml": "yaml",
    "json": "json",
}


def make_markdown_renderer():
    formatter = HtmlFormatter(nowrap=True, noclasses=False)

    def highlight_code(code: str, lang: str, _attrs: str) -> str:
        lang_clean = (lang or "").strip().lower()
        if lang_clean == "mermaid":
            return f'<div class="mermaid">{html.escape(code)}</div>'
        mapped = MINIOS_BOOK_EXPORT_PDF_LEXER_MAP.get(lang_clean, "")
        if mapped and mapped != "text":
            try:
                lexer = get_lexer_by_name(mapped)
                highlighted = highlight(code, lexer, formatter)
                return f'<pre class="code-block"><code class="highlight language-{html.escape(lang_clean)}">{highlighted}</code></pre>'
            except Exception:
                pass
        return f'<pre class="code-block"><code>{html.escape(code)}</code></pre>'

    md = MarkdownIt("commonmark", {"html": True, "linkify": False, "typographer": False, "highlight": highlight_code})
    md.enable("table")
    md.enable("strikethrough")
    return md


def render_markdown_to_html(md: MarkdownIt, text: str) -> str:
    # Override fence rule cleanly so mermaid blocks aren't wrapped in <pre><code>
    tokens = md.parse(text)
    out = []
    # Use md.renderer with custom fence handling
    orig_fence = md.renderer.rules.get("fence")

    def custom_fence(tokens, idx, options, env):
        token = tokens[idx]
        info = (token.info or "").strip().split()[0].lower() if token.info else ""
        if info == "mermaid":
            return f'<div class="mermaid-wrap"><div class="mermaid">\n{html.escape(token.content)}</div></div>\n'
        return options.highlight(token.content, info, "")

    md.renderer.rules["fence"] = custom_fence
    rendered = md.renderer.render(tokens, md.options, {})
    if orig_fence:
        md.renderer.rules["fence"] = orig_fence
    return rendered


def extract_title(md_text: str, fallback: str) -> str:
    for line in md_text.splitlines():
        if line.startswith("# "):
            return line[2:].strip()
    return fallback


def build_html() -> str:
    md_files = sorted(MINIOS_BOOK_EXPORT_PDF_LESSONS_DIR.glob("*.md"))
    if not md_files:
        raise RuntimeError(f"No markdown files found in {MINIOS_BOOK_EXPORT_PDF_LESSONS_DIR}")

    md = make_markdown_renderer()
    pygments_css = HtmlFormatter(style="friendly").get_style_defs(".highlight")

    toc_items = []
    chapters_html = []
    resources = {}

    for idx, path in enumerate(md_files):
        raw = path.read_text(encoding="utf-8")
        title = extract_title(raw, path.stem)
        title = re.sub(r"^(?:Lesson\s+\d+|第\s*\d+\s*课)\s*[：:·]?\s*", "", title)
        anchor = f"ch-{idx:02d}"
        badge = "先修" if idx == 0 else f"第 {idx - 1:02d} 课"
        toc_items.append(
            f'<li><a href="#{anchor}"><span class="toc-badge">{badge}</span>'
            f'<span class="toc-title">{html.escape(title)}</span></a></li>'
        )

        # Keep local navigation inside the PDF. Chrome would otherwise resolve
        # relative links against a temporary HTML directory removed after print.
        def rewrite_link(m):
            label, target = m.group(1), m.group(2)
            if target.startswith(("#", "https://", "http://", "mailto:")):
                return m.group(0)
            local = (path.parent / target.partition("#")[0]).resolve(strict=True)
            if local in md_files:
                return f"[{label}](#ch-{md_files.index(local):02d})"
            rel = local.relative_to(MINIOS_BOOK_EXPORT_PDF_ROOT_DIR).as_posix()
            if rel not in resources:
                resources[rel] = (f"resource-{len(resources)+1}", label, anchor, badge)
            return f"[{label}](#{resources[rel][0]})"

        cleaned = re.sub(r"\[([^\]]+)\]\(([^)]+)\)", rewrite_link, raw)
        body = render_markdown_to_html(md, cleaned)
        chapters_html.append(f'<section class="chapter" id="{anchor}">\n{body}\n</section>')

    if resources:
        rows = "".join(
            f'<tr id="{key}"><td><a href="#{parent}">{badge}</a></td>'
            f'<td>{html.escape(label.strip(chr(96)))}</td><td><code>{html.escape(rel)}</code></td></tr>'
            for rel, (key, label, parent, badge) in resources.items()
        )
        chapters_html.append(
            '<section class="chapter" id="resources"><h1>实验与源码文件索引</h1>'
            '<p>以下路径相对于教材仓库根目录。点击课号可返回首次引用该文件的讲义。'
            '运行教材脚本时保留本版目录，由脚本自行提取对应课程标签。</p>'
            '<table><thead><tr><th>课号</th><th>内容</th><th>仓库路径</th></tr></thead>'
            f'<tbody>{rows}</tbody></table></section>'
        )
        toc_items.append('<li><a href="#resources"><span class="toc-badge">附录</span>'
                         '<span class="toc-title">实验与源码文件索引</span></a></li>')

    toc_html = "\n".join(toc_items)
    all_chapters = "\n".join(chapters_html)

    return f"""<!DOCTYPE html>
<html lang="zh-CN">
<head>
<meta charset="utf-8">
<title>minios 现代操作系统内核渐进式实战课程（RISC-V 64 / C++20）</title>
<style>
@page {{
    size: A4;
    margin: 18mm 16mm 18mm 16mm;
}}

* {{
    box-sizing: border-box;
}}

body {{
    font-family: "PingFang SC", "Hiragino Sans GB", "Microsoft YaHei", -apple-system, BlinkMacSystemFont, sans-serif;
    font-size: 10.2pt;
    line-height: 1.68;
    color: #1f2937;
    margin: 0;
    padding: 0;
}}

/* Cover Page */
.cover {{
    page-break-after: always;
    display: flex;
    flex-direction: column;
    justify-content: center;
    min-height: 250mm;
    padding: 20mm 10mm;
    background: linear-gradient(145deg, #0f172a 0%, #1e293b 55%, #1d4ed8 100%);
    color: #f8fafc;
    border-radius: 8px;
}}

.cover-kicker {{
    font-size: 11pt;
    letter-spacing: 2px;
    text-transform: uppercase;
    color: #93c5fd;
    font-weight: 600;
    margin-bottom: 14px;
}}

.cover h1 {{
    font-size: 28pt;
    line-height: 1.25;
    margin: 0 0 18px 0;
    color: #ffffff;
    border: none;
    padding: 0;
}}

.cover-sub {{
    font-size: 13pt;
    color: #cbd5e1;
    margin-bottom: 34px;
    line-height: 1.6;
}}

.cover-grid {{
    display: grid;
    grid-template-columns: 1fr 1fr;
    gap: 12px;
    margin-top: 10px;
    margin-bottom: 36px;
}}

.cover-card {{
    background: rgba(255, 255, 255, 0.09);
    border: 1px solid rgba(255, 255, 255, 0.16);
    border-radius: 6px;
    padding: 12px 14px;
}}

.cover-card strong {{
    display: block;
    color: #93c5fd;
    font-size: 9.5pt;
    margin-bottom: 4px;
}}

.cover-card span {{
    font-size: 9.2pt;
    color: #e2e8f0;
}}

.cover-footer {{
    margin-top: auto;
    font-size: 9pt;
    color: #94a3b8;
    border-top: 1px solid rgba(255, 255, 255, 0.18);
    padding-top: 14px;
}}

/* TOC Page */
.toc-page {{
    page-break-after: always;
}}

.toc-page h2 {{
    font-size: 18pt;
    color: #0f172a;
    border-bottom: 2px solid #2563eb;
    padding-bottom: 8px;
    margin-top: 0;
}}

.toc-list {{
    list-style: none;
    padding: 0;
    margin: 14px 0 0 0;
}}

.toc-list li {{
    margin: 5px 0;
    border-bottom: 1px dotted #e2e8f0;
    padding-bottom: 4px;
}}

.toc-list a {{
    text-decoration: none;
    color: #1e293b;
    display: flex;
    align-items: baseline;
    gap: 10px;
    font-size: 9.6pt;
}}

.toc-badge {{
    display: inline-block;
    min-width: 56px;
    font-size: 8.2pt;
    font-weight: 600;
    color: #1d4ed8;
    background: #eff6ff;
    border: 1px solid #bfdbfe;
    border-radius: 4px;
    text-align: center;
    padding: 1px 6px;
    flex-shrink: 0;
}}

/* Chapters */
.chapter {{
    page-break-before: always;
}}

.chapter:first-of-type {{
    page-break-before: auto;
}}

h1 {{
    font-size: 17pt;
    color: #0f172a;
    border-bottom: 2.5px solid #2563eb;
    padding-bottom: 6px;
    margin-top: 0;
    margin-bottom: 12px;
    page-break-after: avoid;
}}

h2 {{
    font-size: 13pt;
    color: #1e3a8a;
    border-left: 4px solid #2563eb;
    padding-left: 10px;
    margin-top: 20px;
    margin-bottom: 8px;
    page-break-after: avoid;
}}

h3 {{
    font-size: 11pt;
    color: #0f172a;
    margin-top: 14px;
    margin-bottom: 6px;
    page-break-after: avoid;
}}

p {{
    margin: 6px 0 9px 0;
    text-align: justify;
}}

ul, ol {{
    margin: 5px 0 10px 0;
    padding-left: 20px;
}}

li {{
    margin: 3px 0;
}}

blockquote {{
    margin: 10px 0;
    padding: 8px 14px;
    background: #f8fafc;
    border-left: 4px solid #3b82f6;
    color: #334155;
    border-radius: 0 4px 4px 0;
    font-size: 9.5pt;
}}

blockquote p {{
    margin: 3px 0;
}}

code {{
    font-family: "SF Mono", "Menlo", "Monaco", "Consolas", monospace;
    font-size: 8.8pt;
    background: #f1f5f9;
    color: #0f172a;
    padding: 1px 4px;
    border-radius: 3px;
}}

pre.code-block {{
    background: #f8fafc;
    border: 1px solid #e2e8f0;
    border-radius: 6px;
    padding: 10px 12px;
    overflow-x: hidden;
    white-space: pre-wrap;
    word-break: break-word;
    line-height: 1.48;
    margin: 8px 0 12px 0;
    page-break-inside: avoid;
}}

pre.code-block code {{
    background: transparent;
    padding: 0;
    font-size: 8.2pt;
    color: #1e293b;
}}

table {{
    width: 100%;
    border-collapse: collapse;
    margin: 10px 0 14px 0;
    font-size: 8.8pt;
    page-break-inside: auto;
}}

thead {{
    display: table-header-group;
}}

tr {{
    page-break-inside: avoid;
}}

th {{
    background: #eff6ff;
    color: #1e3a8a;
    font-weight: 600;
    text-align: left;
    padding: 6px 8px;
    border: 1px solid #cbd5e1;
}}

td {{
    padding: 5px 8px;
    border: 1px solid #e2e8f0;
    vertical-align: top;
}}

tbody tr:nth-child(even) {{
    background: #f8fafc;
}}

hr {{
    border: none;
    border-top: 1px solid #e2e8f0;
    margin: 14px 0;
}}

a {{
    color: #2563eb;
    text-decoration: none;
}}

.mermaid-wrap {{
    text-align: center;
    margin: 12px 0 16px 0;
    padding: 10px;
    background: #ffffff;
    border: 1px solid #e2e8f0;
    border-radius: 6px;
    page-break-inside: avoid;
}}

.mermaid svg {{
    max-width: 100% !important;
    max-height: 200mm !important;
    height: auto !important;
}}

{pygments_css}
</style>
</head>
<body>

<div class="cover">
    <div class="cover-kicker">RISC-V 64 · Freestanding C++20 · Linux 6.x 对照实战</div>
    <h1>minios 现代操作系统内核<br/>21 课渐进式实战讲义</h1>
    <div class="cover-sub">
        面向零硬件基础、零汇编基础、零 RISC-V 基础的软件工程师，<br/>
        从启动指令读到进程、存储和网络，再用 Linux 客体核对页表与固定缓冲区。
    </div>
    <div class="cover-grid">
        <div class="cover-card">
            <strong>零门槛硬件与汇编先修</strong>
            <span>完整拆解 CPU/RAM/MMIO/PLIC、开机启动流程、RISC-V 三大特权级与 15 条核心汇编逐行翻译</span>
        </div>
        <div class="cover-card">
            <strong>现代内存管理深水区</strong>
            <span>Buddy / Sv39 / SLUB / COW / rmap / 双链表 LRU / RLE zswap / 2 MiB 大页拆分 / OOM / Mini-KASAN</span>
        </div>
        <div class="cover-card">
            <strong>多核高并发、调度与容器</strong>
            <span>4 核 SMP / RVWMO / EEVDF + PI 锁 / MCS 队列锁 / 有界 MPMC 环 / 局部编号与资源记账</span>
        </div>
        <div class="cover-card">
            <strong>VFS、写时复制、网络与异步 I/O</strong>
            <span>RCU-walk / minifs 与 Extent / WAL / CoW 快照 / NAPI 与 TCP / epoll / io_uring / eBPF</span>
        </div>
    </div>
    <div class="cover-footer">
        全书共 22 篇（1 篇零基础先修手册 + 21 课渐进式实战讲义）· 对应仓库 github.com/aoweichenn/minios（标签 lesson-00 ~ lesson-20）
    </div>
</div>

<div class="toc-page">
    <h2>全书目录（共 22 篇）</h2>
    <ul class="toc-list">
        {toc_html}
    </ul>
</div>

<main>
{all_chapters}
</main>

<script src="https://cdn.jsdelivr.net/npm/mermaid@11/dist/mermaid.min.js"></script>
<script>
if (typeof mermaid !== "undefined") {{
    mermaid.initialize({{
        startOnLoad: true,
        theme: "default",
        securityLevel: "loose",
        flowchart: {{ useMaxWidth: true, htmlLabels: true }},
        sequence: {{ useMaxWidth: true }}
    }});
}}
</script>
</body>
</html>
"""


def main():
    if not os.path.exists(MINIOS_BOOK_EXPORT_PDF_CHROME_PATH):
        print(f"ERROR: Google Chrome not found at {MINIOS_BOOK_EXPORT_PDF_CHROME_PATH}", file=sys.stderr)
        sys.exit(1)

    html_doc = build_html()
    with tempfile.NamedTemporaryFile("w", suffix=".html", delete=False, encoding="utf-8") as tf:
        tf.write(html_doc)
        tmp_html = tf.name

    try:
        with tempfile.TemporaryDirectory(prefix="minios-print-") as profile:
            cmd = [
                MINIOS_BOOK_EXPORT_PDF_CHROME_PATH,
                "--headless=new",
                "--disable-gpu",
                f"--user-data-dir={profile}",
                "--virtual-time-budget=15000",
                "--no-pdf-header-footer",
                f"--print-to-pdf={MINIOS_BOOK_EXPORT_PDF_OUTPUT_PATH}",
                f"file://{tmp_html}",
            ]
            res = subprocess.run(cmd, capture_output=True, text=True, timeout=60)
        if res.returncode != 0:
            print(res.stderr, file=sys.stderr)
            sys.exit(res.returncode)
    finally:
        try:
            os.unlink(tmp_html)
        except OSError:
            pass

    size_kb = MINIOS_BOOK_EXPORT_PDF_OUTPUT_PATH.stat().st_size / 1024.0
    print(f"[PDF] Generated {MINIOS_BOOK_EXPORT_PDF_OUTPUT_PATH} ({size_kb:.1f} KiB)")


if __name__ == "__main__":
    main()
