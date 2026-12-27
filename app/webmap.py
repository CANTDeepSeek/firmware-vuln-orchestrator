"""Web 入口关系图：从 rootfs 的 HTTP 服务器配置 + 启动脚本还原「HTTP 请求 → 服务器 → CGI/解释器 → 脚本」这条链。

G6 的职责是「从汇点往上游溯源」：一个 CGI/脚本里的危险调用，要回答它是不是从
HTTP 请求一路走到这里的。这个模块只做**证据采集**（纯读、有界）：
- 服务器配置：端口、docroot、后缀 → 处理器（cgi.assign / fastcgi / ScriptAlias）、鉴权、加载的模块
- 启动脚本：哪条 init 命令拉起这个服务器
- 目标定位：当前链所在的 ELF / 脚本在 web 入口里是什么角色
  - http-server：它自己接收 HTTP 请求并解析
  - cgi-interpreter：由服务器按后缀以 CGI 方式拉起（环境变量 + stdio 交给它）
  - web-script：docroot 下被 URL 访问、由某个处理器执行的脚本
  - cgi-program：cgi-bin / ScriptAlias 下的独立 CGI 可执行文件
  - not-web：web 配置里找不到入口映射（可能由其它进程 exec/调用）

不给结论，只给原文证据（file:line + text），判定仍由 G6 模型做。
"""
from __future__ import annotations

import os
import re

WEB_SERVER_NAMES = ("lighttpd", "httpd", "boa", "nginx", "uhttpd", "goahead",
                    "mini_httpd", "thttpd", "apache2", "zyhttpd", "alphapd",
                    "micro_httpd", "appweb", "boa-0.94")
CONF_NAMES = ("lighttpd.conf", "httpd.conf", "nginx.conf", "uhttpd.conf",
              "boa.conf", "goahead.conf", "httpd_gconf", "mini_httpd.conf",
              "thttpd.conf", "web.conf")

WEB_HINT_RE = re.compile(
    r"(server\.document-root|cgi\.assign|DocumentRoot|ScriptAlias|uhttpd|"
    r"fastcgi\.server|server\.port|server\.modules|listen_http|server\.php|"
    r"cgi_prefix)", re.I)
SKIP_DIRS = {".git", "node_modules", "proc", "sys", "dev", "mnt", "tmp"}
SKIP_PREFIX = ("usr/lib/", "usr/share/", "usr/include/", "home/", "lib/")

MAX_CONF_SIZE = 512 * 1024
MAX_CONF_FILES = 80


def _rel(root: str, path: str) -> str:
    try:
        return os.path.relpath(path, root).replace("\\", "/")
    except ValueError:
        return path.replace("\\", "/")


def _active(line: str) -> str:
    s = line.strip()
    if not s or s.startswith("#") or s.startswith("//") or s.startswith(";"):
        return ""
    return s


def _find_configs(root: str) -> list[str]:
    out: list[str] = []
    if not root or not os.path.isdir(root):
        return out
    for dirpath, dirnames, filenames in os.walk(root):
        rel_dir = _rel(root, dirpath)
        dirnames[:] = [d for d in dirnames
                       if d not in SKIP_DIRS and not (rel_dir + "/" + d + "/").startswith(SKIP_PREFIX)]
        for name in filenames:
            low = name.lower()
            if not (low in CONF_NAMES or low.endswith((".conf", ".cfg"))):
                continue
            path = os.path.join(dirpath, name)
            try:
                if os.path.getsize(path) > MAX_CONF_SIZE:
                    continue
                with open(path, "r", encoding="utf-8", errors="replace") as handle:
                    text = handle.read()
            except OSError:
                continue
            if not WEB_HINT_RE.search(text):
                continue
            out.append(path)
            if len(out) >= MAX_CONF_FILES:
                return out
    return out


def _collect_var_map(root: str) -> dict[str, str]:
    """收集 etc 下脚本里的 VAR=... 定义（只需能解析 ${LIGHTTPD} 这种）。"""
    mapping: dict[str, str] = {}
    dirs: list[str] = []
    for dirpath, dirnames, filenames in os.walk(root):
        rel = _rel(root, dirpath)
        if "/etc" in ("/" + rel) or rel.endswith("/etc") or "/etc/" in ("/" + rel):
            dirs.append(dirpath)
        if len(dirs) > 12:
            break
    pat = re.compile(r"^\s*([A-Za-z_][A-Za-z0-9_]*)\s*=\s*(.+?)\s*$")
    for dirpath in dirs:
        for name in os.listdir(dirpath):
            if not name.endswith((".sh", ".conf", "rcS", "inittab")) and not name.startswith(("S0", "S1", "S2", "S3", "S4", "S5", "S6", "S7", "S8", "S9")):
                continue
            path = os.path.join(dirpath, name)
            try:
                if not os.path.isfile(path) or os.path.getsize(path) > 200 * 1024:
                    continue
                with open(path, "r", encoding="utf-8", errors="replace") as handle:
                    lines = handle.read().splitlines()
            except OSError:
                continue
            for line in lines:
                m = pat.match(line)
                if not m:
                    continue
                key, value = m.group(1), m.group(2).strip()
                if not key.isupper():
                    continue
                value = value.strip("\"'")
                if value.startswith("/"):
                    mapping[key] = value
                else:
                    words = re.findall(r"[A-Za-z0-9_.\-]+", value)
                    # LIGHTTPD=`${WHICH} lighttpd` → 取最后一个词当程序名
                    if words:
                        mapping[key] = words[-1]
    return mapping


def _resolve_prog(value: str, var_map: dict[str, str]) -> str:
    """把 ${LIGHTTPD} / $VAR 解析成程序名（解析不了返回空）。"""
    m = re.search(r"\$\{?([A-Za-z_][A-Za-z0-9_]*)\}?", value)
    if m:
        return var_map.get(m.group(1), "")
    return ""


def _launchers(root: str, var_map: dict[str, str]) -> list[dict]:
    """找启动/停止 HTTP 服务器的那条 init 命令（file:line + 原文）。"""
    out: list[dict] = []
    seen: set[tuple[str, int]] = set()
    server_rx = re.compile(r"\b(" + "|".join(re.escape(n) for n in WEB_SERVER_NAMES) + r")\b", re.I)
    for dirpath, _dirnames, filenames in os.walk(root):
        rel_dir = _rel(root, dirpath)
        if "/etc/" not in "/" + rel_dir + "/" and not rel_dir.endswith(("/etc", "/rc.d", "/init.d")):
            continue
        for name in filenames:
            low = name.lower()
            if low != "inittab" and low != "inetd.conf" and not low.startswith("s0"):
                continue
            path = os.path.join(dirpath, name)
            try:
                if os.path.getsize(path) > 200 * 1024:
                    continue
                with open(path, "r", encoding="utf-8", errors="replace") as handle:
                    lines = handle.read().splitlines()
            except OSError:
                continue
            for idx, line in enumerate(lines, 1):
                active = _active(line)
                if not active:
                    continue
                if not (server_rx.search(active) or any(
                        _resolve_prog(active, var_map) in WEB_SERVER_NAMES for _ in [0])):
                    continue
                if not re.search(r"(start-stop-daemon|init|respawn|&\s*$|\sstart\b|\brun\b)", active, re.I):
                    continue
                key = (_rel(root, path), idx)
                if key in seen:
                    continue
                seen.add(key)
                prog = ""
                for m in re.finditer(r"\$\{?([A-Za-z_][A-Za-z0-9_]*)\}?", active):
                    val = var_map.get(m.group(1), "")
                    if val in WEB_SERVER_NAMES:
                        prog = val
                        break
                if not prog:
                    found = server_rx.search(active)
                    prog = found.group(1).lower() if found else ""
                out.append({"file": key[0], "line": idx, "text": active[:200],
                            "binary": prog})
                if len(out) >= 12:
                    return out
    return out


def _rel_prefix(conf_rel: str) -> str:
    """配置相对路径去掉 /etc/... 部分 = rootfs 前缀（如 root-2.0.3）。"""
    if "/etc/" in "/" + conf_rel:
        return ("/" + conf_rel).split("/etc/", 1)[0].strip("/")
    return ""


def _exists_in_rootfs(root: str, prefix: str, path: str) -> bool:
    rel = str(path or "").strip().lstrip("/")
    if not rel:
        return False
    cand = os.path.join(root, prefix, rel) if prefix else os.path.join(root, rel)
    return os.path.isfile(cand)


def _parse_lighttpd(root: str, conf_rel: str, lines: list[str], prefix: str,
                    var_map: dict[str, str], launches: list[dict]) -> dict:
    active = [(idx, _active(line)) for idx, line in enumerate(lines, 1)]
    active = [(idx, s) for idx, s in active if s]
    evidence: list[dict] = []

    def add_ev(idx: int, text: str) -> None:
        evidence.append({"file": conf_rel, "line": idx, "text": text[:200]})

    docroot, doc_ev = "", []
    ports: list[str] = []
    port_ev: list[int] = []
    handlers: list[dict] = []
    modules: list[str] = []
    auth: list[str] = []
    sockets: list[str] = []

    for idx, s in active:
        m = re.search(r'server\.document-root\s*=\s*["\']([^"\']+)["\']', s)
        if m and not docroot:
            docroot = m.group(1)
            doc_ev.append(idx)
        m = re.search(r"server\.port\s*=\s*(\d+)", s)
        if m:
            ports.append(f"{m.group(1)} (server.port)")
            port_ev.append(idx)
        m = re.search(r'\$SERVER\["socket"\]\s*==\s*"([^"]+)"', s)
        if m:
            sockets.append(m.group(1))
            port_ev.append(idx)
        for m in re.finditer(r'["\']([^"\']*)["\']\s*=>\s*["\']([^"\']*)["\']', s):
            suffix, target = m.group(1).lower(), m.group(2)
            # 只接受后缀映射（.php/.cgi）或 cgi.assign 的空后缀直接执行写法。
            if suffix and not re.fullmatch(r"\.[A-Za-z0-9_-]+", suffix):
                continue
            if not suffix and "cgi.assign" not in s:
                continue
            direct = target == ""
            if not direct and not target.startswith("/"):
                continue
            handlers.append({
                "suffix": suffix, "target": target,
                "exists": True if direct else _exists_in_rootfs(root, prefix, target),
                "direct": direct,
                "file": conf_rel, "line": idx, "text": s[:180],
            })
            add_ev(idx, s)
        if "fastcgi.server" in s or "bin-path" in s:
            handlers.append({"suffix": "", "target": s[:160], "exists": None,
                             "file": conf_rel, "line": idx, "text": s[:180], "note": "fastcgi/scgi 配置行"})
            add_ev(idx, s)
        for mod in ("mod_cgi", "mod_fastcgi", "mod_scgi", "mod_proxy", "mod_auth", "mod_ssl"):
            if mod in s and mod not in modules:
                modules.append(f"{mod} ({conf_rel}:{idx})")
        if re.search(r"\b(auth\.require|auth\.backend|url\.access-deny)\b", s):
            auth.append(f"{conf_rel}:{idx} {s[:140]}")
    if docroot:
        for idx in doc_ev:
            add_ev(idx, lines[idx - 1].strip())
    if not ports:
        ports.append("80 (未显式配置，服务器默认)")
    # 去重 handler（同 suffix+target 只留一条）
    uniq: list[dict] = []
    seen_h: set[tuple[str, str]] = set()
    for h in handlers:
        key = (h.get("suffix", ""), h.get("target", ""))
        if key in seen_h:
            continue
        seen_h.add(key)
        uniq.append(h)
    handlers = uniq
    return {
        "binary": "lighttpd",
        "config": conf_rel,
        "docroot": docroot,
        "ports": ports + ([f"socket {x}" for x in sockets] if sockets else []),
        "handlers": handlers,
        "modules": modules,
        "auth": auth,
        "evidence": evidence,
        "launchers": [x for x in launches if x.get("binary") in ("lighttpd", "")][:4],
    }


def _parse_generic(root: str, conf_rel: str, lines: list[str], prefix: str,
                   launches: list[dict]) -> dict:
    active = [(idx, _active(line)) for idx, line in enumerate(lines, 1)]
    active = [(idx, s) for idx, s in active if s]
    evidence: list[dict] = []
    docroot = ""
    ports: list[str] = []
    handlers: list[dict] = []
    for idx, s in active:
        m = re.search(r"^\s*DocumentRoot\s+\"?([^\"\s]+)", s, re.I)
        if m and not docroot:
            docroot = m.group(1)
            evidence.append({"file": conf_rel, "line": idx, "text": s[:180]})
        m = re.search(r"^\s*Listen\s+([0-9.:]+)", s)
        if m:
            ports.append(m.group(1))
            evidence.append({"file": conf_rel, "line": idx, "text": s[:180]})
        m = re.search(r"^\s*listen\s+.*?(\d+)\s*;", s, re.I)
        if m and not s.strip().lower().startswith("listen_http"):
            if m.group(1) not in [p.split()[0] for p in ports]:
                ports.append(m.group(1))
                evidence.append({"file": conf_rel, "line": idx, "text": s[:180]})
        m = re.search(r"^\s*root\s+([^;]+);", s)
        if m and not docroot:
            docroot = m.group(1).strip().strip("\"'")
            evidence.append({"file": conf_rel, "line": idx, "text": s[:180]})
        for m in re.finditer(r'["\'](\.[A-Za-z0-9_-]+)["\']\s*=>\s*["\'](/[^"\']+)["\']', s):
            handlers.append({"suffix": m.group(1).lower(), "target": m.group(2),
                             "exists": _exists_in_rootfs(root, prefix, m.group(2)),
                             "file": conf_rel, "line": idx, "text": s[:180]})
            evidence.append({"file": conf_rel, "line": idx, "text": s[:180]})
        m = re.search(r"ScriptAlias\s+(\S+)\s+\"?([^\"\s]+)", s)
        if m:
            handlers.append({"suffix": "", "target": m.group(2), "urlPrefix": m.group(1),
                             "exists": _exists_in_rootfs(root, prefix, m.group(2)),
                             "file": conf_rel, "line": idx, "text": s[:180]})
            evidence.append({"file": conf_rel, "line": idx, "text": s[:180]})
        if re.search(r"(cgi_prefix|cgi-bin|AddHandler\s+cgi-script|auth_basic|Require\s|AuthType)", s, re.I):
            evidence.append({"file": conf_rel, "line": idx, "text": s[:180]})
    if not ports:
        ports = ["80 (默认)"]
    return {
        "binary": "",
        "config": conf_rel,
        "docroot": docroot,
        "ports": ports,
        "handlers": handlers,
        "modules": [],
        "auth": [],
        "evidence": evidence,
        "launchers": launches[:4],
    }


def discover(root: str) -> dict:
    """扫描 rootfs → {servers:[{config,docroot,ports,handlers,launchers,evidence...}]}（纯读、有界）。"""
    if not root or not os.path.isdir(root):
        return {"servers": []}
    var_map = _collect_var_map(root)
    launches = _launchers(root, var_map)
    servers: list[dict] = []
    for path in _find_configs(root):
        conf_rel = _rel(root, path)
        try:
            with open(path, "r", encoding="utf-8", errors="replace") as handle:
                lines = handle.read().splitlines()
        except OSError:
            continue
        prefix = _rel_prefix(conf_rel)
        low = path.lower()
        text_head = "\n".join(lines[:80])
        if "lighttpd" in low or "server.document-root" in text_head or "cgi.assign" in text_head:
            srv = _parse_lighttpd(root, conf_rel, lines, prefix, var_map, launches)
            srv["binary"] = "lighttpd"
        else:
            srv = _parse_generic(root, conf_rel, lines, prefix, launches)
        srv["rootfsPrefix"] = prefix
        if srv.get("handlers"):
            for h in srv["handlers"]:
                for l in launches:
                    if l.get("binary") and l.get("binary") in (srv.get("binary") or ""):
                        h.setdefault("launcher", l)
        servers.append(srv)
    return {"servers": servers}


# 文件角色判定（attach 时用，不落盘）

def _match_handler(rel: str, handlers: list[dict]) -> list[dict]:
    """当前文件/ELF 是不是某个后缀的处理器目标（如 php）。"""
    out: list[dict] = []
    rel_norm = "/" + rel.lstrip("/")
    for h in handlers:
        target = str(h.get("target") or "").strip()
        if not target.startswith("/"):
            continue
        t_rel = target.strip("/")
        if rel_norm.endswith("/" + t_rel):
            out.append(h)
    return out


def _match_server(rel: str, server: dict) -> bool:
    base = os.path.basename(rel).lower()
    if base in WEB_SERVER_NAMES:
        return True
    binary = str(server.get("binary") or "").lower()
    if binary and binary in base:
        return True
    for l in server.get("launchers") or []:
        prog = str(l.get("binary") or "").lower()
        if prog and prog in base:
            return True
    return False


def _under_docroot(rel: str, docroot: str) -> tuple[bool, str]:
    """rel 是否在 docroot 下 → (是否, 对应 URL 路径)。"""
    if not docroot:
        return False, ""
    droot = docroot.strip("/")
    rel_norm = "/" + rel.strip("/")
    needle = "/" + droot + "/"
    if needle in rel_norm:
        tail = rel_norm.split(needle, 1)[1]
        return True, "/" + tail
    return False, ""


def _cgi_bin_url(rel: str, server: dict) -> str:
    """cgi-bin / ScriptAlias 下文件的 URL 前缀。"""
    for h in server.get("handlers") or []:
        prefix = str(h.get("urlPrefix") or "")
        target = str(h.get("target") or "").lstrip("/")
        rel_norm = rel.lstrip("/")
        if prefix and target and (rel_norm == target or rel_norm.startswith(target.rstrip("/") + "/")):
            return prefix.rstrip("/") + "/" + os.path.basename(rel)
    return ""


def _server_evidence(srv: dict) -> list[dict]:
    """服务器关键配置行 + 启动命令，供模型逐字引用。"""
    ev = list(srv.get("evidence") or [])
    for item in srv.get("launchers") or []:
        ev.append({"file": item.get("file", ""), "line": item.get("line", 0),
                   "text": str(item.get("text") or "")[:200]})
    return ev[:14]


def attach(sliced: dict, chain: dict, target: dict) -> dict:
    """给 G6 切片挂上 webEntry（HTTP 入口关系）。失败/无配置时返回原 sliced 不动。"""
    if not isinstance(sliced, dict):
        return sliced
    root = str(target.get("artifacts_dir") or target.get("artifactsDir") or "")
    if not root or not os.path.isdir(root):
        return sliced
    # 当前链对象：源码链有 file；二进制链用 binaryPath（facts.input）或 binary 名
    obj = ""
    if sliced.get("kind") == "source":
        obj = str(sliced.get("file") or "")
    else:
        raw = str(sliced.get("binaryPath") or sliced.get("binary") or "")
        if raw:
            try:
                obj = os.path.relpath(raw, root).replace("\\", "/") if os.path.isabs(raw) else raw.replace("\\", "/")
            except ValueError:
                obj = raw.replace("\\", "/")
    if not obj:
        return sliced
    data = discover(root)
    servers = data.get("servers") or []
    if not servers:
        return sliced

    role, evidence, matched_servers = "not-web", [], []
    detail: dict = {}

    # 1) http-server
    for srv in servers:
        if _match_server(obj, srv):
            role = "http-server"
            matched_servers.append(srv)
    # 2) cgi-interpreter
    if role == "not-web":
        for srv in servers:
            hits = _match_handler(obj, srv.get("handlers") or [])
            if hits:
                role = "cgi-interpreter"
                detail["handlers"] = hits
                matched_servers.append(srv)
    # 3) docroot 下的脚本 / 静态文件
    if role == "not-web":
        for srv in servers:
            under, url = _under_docroot(obj, srv.get("docroot") or "")
            if under:
                ext = os.path.splitext(obj)[1].lower()
                h = next((x for x in (srv.get("handlers") or [])
                          if str(x.get("suffix") or "").lower() == ext), None)
                role = "web-script" if h else "static-file"
                detail["url"] = url
                if h:
                    detail["handlers"] = [h]
                matched_servers.append(srv)
                break
    # 4) cgi-bin / ScriptAlias 下的独立 CGI
    if role == "not-web":
        for srv in servers:
            low = "/" + obj.lower() + "/"
            if "/cgi-bin/" in low or "/cgi/" in low:
                role = "cgi-program"
                detail["url"] = "/cgi-bin/" + os.path.basename(obj)
                matched_servers.append(srv)
                break

    for srv in matched_servers:
        evidence.extend(_server_evidence(srv))
    # 去重 evidence（按 file:line:前 80 字）
    seen: set[tuple] = set()
    uniq_ev: list[dict] = []
    for e in evidence:
        key = (str(e.get("file")), e.get("line"), str(e.get("text"))[:80])
        if key in seen:
            continue
        seen.add(key)
        uniq_ev.append({"file": e.get("file", ""), "line": e.get("line", 0),
                        "text": str(e.get("text") or "")[:200]})
        if len(uniq_ev) >= 18:
            break

    servers_brief = [{
        "binary": s.get("binary", ""),
        "config": s.get("config", ""),
        "docroot": s.get("docroot", ""),
        "rootfsPrefix": s.get("rootfsPrefix", ""),
        "ports": s.get("ports", []),
        "handlers": [{"suffix": h.get("suffix"), "target": h.get("target"),
                      "exists": h.get("exists"), "file": h.get("file"), "line": h.get("line")}
                     for h in (s.get("handlers") or [])][:8],
        "modules": s.get("modules", [])[:6],
        "auth": s.get("auth", [])[:4],
    } for s in (matched_servers or servers)[:3]]

    if role == "http-server":
        via = ("HTTP 请求首先到达本进程：请求行 / 请求头 / 请求体由它接收并解析；"
               "它按 docroot 与后缀处理器映射决定是否把请求交给 CGI/解释器。")
    elif role == "cgi-interpreter":
        hs = detail.get("handlers") or []
        suffixes = ", ".join(sorted({h.get("suffix", "") for h in hs}))
        via = (f"服务器对 docroot 下后缀为 {suffixes or '?'} 的 URL 以 CGI 方式拉起本二进制执行对应脚本；"
               "请求方法、URL/查询串、请求头、Cookie、请求体通过 CGI 环境变量（REQUEST_METHOD/QUERY_STRING/"
               "CONTENT_LENGTH/CONTENT_TYPE/HTTP_*）与 stdio 交给它。")
    elif role == "web-script":
        hs = detail.get("handlers") or []
        h = hs[0] if hs else {}
        via = (f"外部访问 URL {detail.get('url', '')}（docroot 下的脚本，由服务器端口提供）；"
               + (f"后缀 {h.get('suffix')} 交给 {h.get('target')} 解释执行。" if h else "未找到后缀处理器。"))
    elif role == "cgi-program":
        via = f"外部访问 {detail.get('url', '')}，由服务器以 CGI 方式直接执行本程序；请求数据经 CGI 环境变量与 stdio 传入。"
    elif role == "static-file":
        via = "位于 docroot 下，但没有配置脚本处理器——按静态文件处理，不会执行代码。"
    else:
        via = ("在 web 服务器配置里找不到本对象的入口映射（既不是服务器本体、也不是处理器/脚本/CGI）；"
               "若存在 HTTP 入口，只能来自脚本 exec 或别的进程调用，参见 chain.steps / crossFile.execTargets。")

    web = {
        "note": ("webEntry 来自 rootfs 的 HTTP 服务器配置与 init 启动脚本原文（有界采集）："
                 "role=对象在 web 入口里的角色；servers=服务器端口/docroot/后缀处理器/鉴权；"
                 "via=从 HTTP 请求到该对象的路径；evidence=可逐字引用的配置/启动行。"
                 "role=not-web 表示没找到 web 入口映射，不代表一定不可达（可能被脚本 exec 或守护进程调用）。"),
        "role": role,
        "target": obj,
        "via": via,
        "url": detail.get("url", ""),
        "servers": servers_brief,
        "evidence": uniq_ev,
    }
    out = dict(sliced)
    out["webEntry"] = web
    return out


def web_entry_corpus(web: dict) -> str:
    """webEntry 里可被 evidence 引用的原文（配置行/启动行）。"""
    if not isinstance(web, dict):
        return ""
    parts = [str(web.get("via") or "")]
    for item in web.get("evidence") or []:
        if isinstance(item, dict):
            parts.append(str(item.get("text") or ""))
    for srv in web.get("servers") or []:
        if isinstance(srv, dict):
            for h in srv.get("handlers") or []:
                if isinstance(h, dict):
                    parts.append(f"{h.get('suffix')} => {h.get('target')}")
    return "\n".join(p for p in parts if p)
