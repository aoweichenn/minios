"""只读源码检查共用的 C++ 注释和字面量屏蔽。"""
import re


def mask_literals(source):
    # 屏蔽注释、字符串和字符，保留行号。数字分隔符（如 10'000）不属于字符字面量。
    ignored = r"""//[^\n]*|/\*.*?\*/|"(?:[^"\\]|\\.)*"|(?<!\w)'(?:[^'\\\n]|\\.)*'"""
    return re.sub(ignored, lambda m: "\n" * m[0].count("\n") + " ", source, flags=re.S)
