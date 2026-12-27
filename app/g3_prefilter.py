"""G3 廉价规则预筛（保守）：只跳过能用一两条局部事实证明“写不坏”的候选。

原则：宁可漏过、交给 LLM，也不误杀真漏洞。只接受同函数内、同一危险函数
所有调用点都能由简单规则证明安全的情况。证据原文会写进 localAnalysis。

支持：
- memcpy/memmove：目标为已声明数组，长度是数值常量或 sizeof(同一目标) 且不超界；
- strcpy：目标是已声明数组，来源是简单字符串字面量且能容纳；
- sprintf：目标是已声明数组，format 是无 % 的简单字面量且能容纳；
- system/popen：命令是纯字符串字面量（没有变量拼接）；
- strncpy：长度 <= 已声明目标数组大小（即使它目前不在 DANGEROUS 里也先支持）。
"""
from __future__ import annotations

import re
from typing import Any


_BUF_DECL = re.compile(
    r"(?m)^\s*((?:unsigned\s+|signed\s+)?[A-Za-z_]\w*|\b[A-Za-z_]\w*\s+\w+)"
    r"\s+([A-Za-z_]\w*)\s*\[\s*(\d+)\s*\]\s*;")
_CALL_RX_CACHE: dict[str, re.Pattern] = {}
_NUM_RX = re.compile(r"^(?:0[xX][0-9a-fA-F]+|\d+)[uUlL]*$")
_SIZEOF_RX = re.compile(r"^sizeof\s*\(\s*([A-Za-z_]\w*)\s*\)$")
_SIMPLE_LITERAL_RX = re.compile(r'^"([^"\\%]*)"$')  # no escapes, no % (conservative)
_PLAIN_LITERAL_RX = re.compile(r'^"([^"\\]*)"$')
_BUFFER_SIZE = {
    "char": 1, "_byte": 1, "uint8_t": 1, "unsignedchar": 1, "signedchar": 1,
    "short": 2, "int16_t": 2, "_word": 2, "__int16": 2,
    "int": 4, "_dword": 4, "uint32_t": 4, "__int32": 4, "unsignedint": 4,
    "int32_t": 4, "uint16_t": 2, "ushort": 2, "dword": 4,
}


def _type_size(type_text: str) -> int:
    text = re.sub(r"\s+", "", str(type_text or "")).lower()
    text = text.replace("unsigned", "unsigned").replace("signed", "signed")
    if text in _BUFFER_SIZE:
        return _BUFFER_SIZE[text]
    # 例如 _BYTE / __int8 / unsigned __int8 / char
    if "byte" in text or "char" in text or "int8" in text:
        return 1
    if "word" in text or "int16" in text or "short" in text:
        return 2
    if "dword" in text or "int32" in text or text.endswith("int"):
        return 4
    return 0


def _buffer_sizes(pseudo: str) -> dict[str, int]:
    """Hex-Rays 风格伪代码里的局部数组：char s[64] → {"s":64}。"""
    out: dict[str, int] = {}
    for match in _BUF_DECL.finditer(pseudo or ""):
        type_text = match.group(1)
        name = match.group(2)
        try:
            count = int(match.group(3))
        except ValueError:
            continue
        width = _type_size(type_text)
        if width:
            out[name] = max(out.get(name, 0), count * width)
    return out


def _calls(text: str, import_name: str) -> list[str]:
    """Extract full call expressions (paren balanced) for import_name."""
    rx = _CALL_RX_CACHE.get(import_name)
    if rx is None:
        rx = re.compile(r"\b" + re.escape(import_name) + r"\s*\(")
        _CALL_RX_CACHE[import_name] = rx
    out: list[str] = []
    for match in rx.finditer(text or ""):
        start = match.start()
        i = match.end()
        depth = 1
        quote = ""
        escaped = False
        while i < len(text) and depth > 0:
            ch = text[i]
            if quote:
                if escaped:
                    escaped = False
                elif ch == "\\":
                    escaped = True
                elif ch == quote:
                    quote = ""
            elif ch in ('"', "'"):
                quote = ch
            elif ch == "(":
                depth += 1
            elif ch == ")":
                depth -= 1
            i += 1
        if depth == 0:
            out.append(text[start:i])
    return out


def _split_args(inner: str) -> list[str]:
    args: list[str] = []
    cur: list[str] = []
    depth = 0
    quote = ""
    escaped = False
    for ch in inner:
        if quote:
            cur.append(ch)
            if escaped:
                escaped = False
            elif ch == "\\":
                escaped = True
            elif ch == quote:
                quote = ""
            continue
        if ch in ('"', "'"):
            quote = ch
            cur.append(ch)
            continue
        if ch in "([{":
            depth += 1
        elif ch in ")]}":
            depth = max(0, depth - 1)
        if ch == "," and depth == 0:
            args.append("".join(cur).strip())
            cur = []
        else:
            cur.append(ch)
    if "".join(cur).strip():
        args.append("".join(cur).strip())
    return args


def _arg(parts: list[str], idx: int) -> str:
    if idx < 0 or idx >= len(parts):
        return ""
    text = parts[idx].strip()
    # Hex-Rays may print named args: dest: foo, n: 0x10.
    text = re.sub(r"^[A-Za-z_]\w*\s*:\s*", "", text).strip()
    # strip a simple C cast in front: (char *)buf
    text = re.sub(r"^\(\s*[A-Za-z_][A-Za-z0-9_\s*]*\)\s*", "", text).strip()
    return text


def _plain_var(text: str) -> str:
    m = re.fullmatch(r"&?\s*([A-Za-z_]\w*)", text or "")
    return m.group(1) if m else ""


def _literal_len(text: str, allow_percent: bool = False) -> int | None:
    rx = _PLAIN_LITERAL_RX if allow_percent else _SIMPLE_LITERAL_RX
    m = rx.match((text or "").strip())
    if not m:
        return None
    return len(m.group(1)) + 1  # NUL


def _num(text: str) -> int | None:
    text = (text or "").strip()
    if not _NUM_RX.match(text):
        return None
    try:
        return int(text.rstrip("uUlL"), 0)
    except ValueError:
        return None


def _proof_for(import_name: str, call: str, bufs: dict[str, int]) -> str:
    """Return a human-readable proof if this one call is obviously safe."""
    inner = call[call.find("(") + 1:-1] if "(" in call and call.endswith(")") else ""
    args = _split_args(inner)
    if import_name in ("memcpy", "memmove"):
        if len(args) < 3:
            return ""
        dest = _plain_var(_arg(args, 0))
        size = bufs.get(dest)
        if not dest or not size:
            return ""
        length = _arg(args, 2)
        num = _num(length)
        if num is not None and num <= size:
            return f"{import_name} 长度是常量 {num}，目标 {dest}[{size}] 足够"
        m = _SIZEOF_RX.match(length)
        if m and m.group(1) == dest:
            return f"{import_name} 长度 sizeof({dest}) == 目标大小 {size}"
        return ""
    if import_name == "strncpy":
        if len(args) < 3:
            return ""
        dest = _plain_var(_arg(args, 0))
        size = bufs.get(dest)
        if not dest or not size:
            return ""
        length = _arg(args, 2)
        num = _num(length)
        if num is not None and num <= size:
            return f"strncpy 长度是常量 {num}，目标 {dest}[{size}] 足够"
        m = _SIZEOF_RX.match(length)
        if m and m.group(1) == dest:
            return f"strncpy 长度 sizeof({dest}) == 目标大小 {size}"
        return ""
    if import_name == "strcpy":
        if len(args) < 2:
            return ""
        dest = _plain_var(_arg(args, 0))
        size = bufs.get(dest)
        lit = _literal_len(_arg(args, 1))
        if dest and size and lit is not None and lit <= size:
            return f"strcpy 来源是 {lit - 1} 字面量，目标 {dest}[{size}] 足够"
        return ""
    if import_name == "sprintf":
        if len(args) < 2:
            return ""
        dest = _plain_var(_arg(args, 0))
        size = bufs.get(dest)
        lit = _literal_len(_arg(args, 1), allow_percent=True)
        if lit is not None and size and lit <= size and "%" not in _arg(args, 1):
            return f"sprintf 是固定格式串（无 %），目标 {dest}[{size}] 足够"
        return ""
    if import_name in ("system", "popen"):
        cmd = _arg(args, 0)
        if _PLAIN_LITERAL_RX.match((cmd or "").strip()):
            return f"{import_name} 参数是固定字符串字面量（无变量拼接）"
        return ""
    return ""


def obvious_safe(facts: dict, chain: dict) -> dict | None:
    """If the candidate is provably safe by simple local rules, return proof dict.

    Return None means "not proven safe" (must go to the LLM).
    """
    if not isinstance(facts, dict) or not isinstance(chain, dict):
        return None
    dk = str(chain.get("dedup_key") or chain.get("dedupKey") or "")
    parts = dk.split(":")
    if len(parts) < 5 or parts[0] != "ida":
        return None
    func_ea = parts[-3].lower()
    import_name = str(parts[-2] or "").strip().lower()
    if not import_name:
        return None
    # When called from the engine, row fields are dedup_key; view fields dedupKey.
    fn = None
    for item in facts.get("functions") or []:
        if str(item.get("ea") or "").lower() == func_ea:
            fn = item
            break
    if not fn:
        return None
    pseudo = str(fn.get("pseudocode") or "")
    if not pseudo:
        return None
    calls = _calls(pseudo, import_name)
    if not calls:
        return None
    bufs = _buffer_sizes(pseudo)
    proofs = []
    for call in calls:
        proof = _proof_for(import_name, call, bufs)
        if not proof:
            return None
        proofs.append(proof)
    return {
        "reason": "规则预筛：本函数内 %s 的全部 %d 处调用均可由局部常量证明安全（%s）"
                  % (import_name, len(calls), proofs[0]),
        "evidence": [c[:300] for c in calls[:3]],
        "verdict": "local_safe",
    }
