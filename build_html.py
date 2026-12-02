#!/usr/bin/env python3
import difflib
import html
import json
import os
import pathlib
import re
import sys
from collections import defaultdict

VERSION_META = [
    {
        "tag": "chromium-m67",
        "era": "1st Breakthrough: Cross-Origin Site Isolation Enabled by Default (2018)",
        "notes": "Shipped Site Isolation (SiteInstanceImpl) in response to Spectre/Meltdown, isolating cross-site iframes into separate sandboxed OS processes.",
        "start_files": [
            "content/browser/site_instance_impl.cc",
            "content/browser/renderer_host/render_process_host_impl.cc",
            "mojo/core/core.cc",
            "sandbox/linux/seccomp-bpf/sandbox_bpf.cc"
        ]
    },
    {
        "tag": "chromium-m90",
        "era": "2nd Breakthrough: Out-of-Process NetworkService & HTTP/3 QUIC (2021)",
        "notes": "Isolated net/ into a dedicated NetworkService utility process with production QUIC/HTTP3 and triple-keyed HTTP cache partitioning.",
        "start_files": [
            "services/network/network_service.cc",
            "net/quic/quic_chromium_client_session.cc",
            "base/task/sequence_manager/sequence_manager_impl.cc",
            "base/allocator/partition_allocator/partition_root.h"
        ]
    },
    {
        "tag": "chromium-latest",
        "era": "Modern Microkernel: MiraclePtr (raw_ptr) UAF Quarantine & Hardened IPC",
        "notes": "Modern PartitionAlloc MiraclePtr dangling-pointer quarantine, lock-free SequenceManager, and hardened seccomp-bpf syscall policies.",
        "start_files": [
            "base/allocator/partition_allocator/src/partition_alloc/partition_root.h",
            "base/task/sequence_manager/sequence_manager_impl.cc",
            "content/browser/renderer_host/navigation_request.cc",
            "mojo/core/core.cc"
        ]
    },
]

MACHINE_HOTSPOTS = [
    ("base/allocator/partition_allocator/page_allocator_internals_posix.h", "Direct OS mmap/mprotect virtual memory syscalls [Base V]"),
    ("base/allocator/partition_allocator/src/partition_alloc/page_allocator_internals_posix.h", "Modern PartitionAlloc OS page-table syscalls [Base V]"),
    ("base/message_loop/message_pump_epoll.cc", "Linux kernel epoll I/O readiness multiplexer [Base E]"),
    ("mojo/public/cpp/platform/platform_channel.cc", "OS Unix socketpair & SCM_RIGHTS FD capability passing [Base E]"),
    ("sandbox/linux/seccomp-bpf/sandbox_bpf.cc", "Linux prctl(PR_SET_SECCOMP) & BPF syscall firewall [Base E]"),
    ("net/socket/tcp_socket_posix.cc", "Raw OS non-blocking TCP sockets [Base E]"),
]

VERSIONS = [v["tag"] for v in VERSION_META]
VALID_EXTS = (".cc", ".cpp", ".c", ".h", ".mojom")
SKIP_DIRS = {".git", "test", "tests", "unittests", "testing", "fuzz", "fuzzer", "tools"}

IGNORE_WORDS = {
    "if", "else", "for", "while", "do", "switch", "case", "default", "break",
    "continue", "return", "goto", "sizeof", "typedef", "struct", "union", "enum",
    "class", "namespace", "template", "typename", "using", "public", "private",
    "protected", "virtual", "override", "final", "static", "extern", "const",
    "constexpr", "volatile", "inline", "void", "char", "short", "int", "long",
    "float", "double", "bool", "auto", "signed", "unsigned", "NULL", "nullptr",
    "true", "false", "uint32_t", "uint64_t", "int32_t", "int64_t", "size_t",
    "base", "content", "net", "mojo", "std"
}

CORE_PRIMITIVES = {
    "PartitionRoot", "Alloc", "Free", "raw_ptr", "SequenceManagerImpl", "PostTask",
    "CreateMessagePipe", "WriteMessage", "ReadMessage", "RenderProcessHostImpl",
    "SiteInstanceImpl", "NavigationRequest", "SandboxBPF", "QuicChromiumClientSession"
}

MACRO_DEF_RE = re.compile(r"^\s*#\s*define\s+([a-zA-Z_]\w*)(.*)")
CPP_FUNC_RE = re.compile(r"^[a-zA-Z_][\w:<>\s\*&]*?\b([a-zA-Z_]\w*)\s*\([^;]*?\)\s*(?:const\s*)?(?:override\s*)?\{?\s*$")
TYPE_DEF_RE = re.compile(r"^\s*(?:typedef\s+)?(?:struct|class|union|enum|interface)\s+([a-zA-Z_]\w*)")
INCLUDE_RE = re.compile(r'^(\s*#\s*include\s*)(&quot;|&lt;)([^&]+)(&quot;|&gt;)')
ARCH_IFDEF_RE = re.compile(r"^\s*#\s*(?:if|ifdef|elif)\b.*(?:__x86_64__|__aarch64__|__riscv|OS_LINUX|OS_POSIX|ARCH_CPU_)")
def scan_dir(base_dir: pathlib.Path):
    files = {}
    if not base_dir.exists():
        return files
    for root, dirs, filenames in os.walk(base_dir):
        dirs[:] = [d for d in dirs if d not in SKIP_DIRS]
        for fname in filenames:
            if fname.endswith(VALID_EXTS) and not fname.endswith(("_unittest.cc", "_browsertest.cc", "_perftest.cc")):
                full_path = pathlib.Path(root) / fname
                rel_path = full_path.relative_to(base_dir).as_posix()
                files[rel_path] = full_path.read_text(encoding="utf-8", errors="replace")
    return files


def index_version(files: dict):
    defs = defaultdict(list)
    tooltips = {}
    for path, text in files.items():
        for idx, line in enumerate(text.splitlines(), 1):
            for rx in (MACRO_DEF_RE, CPP_FUNC_RE, TYPE_DEF_RE):
                m = rx.match(line)
                if m and m.group(1) not in IGNORE_WORDS:
                    sym = m.group(1)
                    defs[sym].append([path, idx])
                    tooltips.setdefault(sym, line.strip()[:120])
                    break

    known = set(defs.keys())
    def_locs = {tuple(loc) for locs in defs.values() for loc in locs}
    refs = defaultdict(list)

    for path, text in files.items():
        for idx, line in enumerate(text.splitlines(), 1):
            code_part = line.split("//")[0]
            for m in re.finditer(r"\b([a-zA-Z_]\w*)\b", code_part):
                w = m.group(1)
                if w in known and len(refs[w]) < 120 and (path, idx) not in def_locs:
                    refs[w].append([path, idx])

    xref = {sym: {"defs": defs[sym][:25], "refs": refs[sym]} for sym in known}
    return xref, tooltips


def resolve_include(inc_path: str, cur_path: str, all_paths: set):
    if inc_path in all_paths:
        return inc_path
    cur_dir = pathlib.PurePosixPath(cur_path).parent
    norm = os.path.normpath(str(cur_dir / inc_path)).replace("\\", "/")
    return norm if norm in all_paths else None


def compute_added_lines(prev_text: str | None, cur_text: str) -> set:
    if not prev_text:
        return set()
    added = set()
    matcher = difflib.SequenceMatcher(None, prev_text.splitlines(), cur_text.splitlines(), autojunk=False)
    for tag, _, _, j1, j2 in matcher.get_opcodes():
        if tag in ("insert", "replace"):
            added.update(range(j1 + 1, j2 + 1))
    return added


HTML_TEMPLATE = """<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<title>{tag} — {path}</title>
<style>
  body {{ margin: 0; font-family: ui-monospace, SFMono-Regular, Menlo, monospace; background: #0d1117; color: #c9d1d9; display: flex; flex-direction: column; height: 100vh; }}
  header {{ background: #161b22; padding: 10px 16px; border-bottom: 1px solid #30363d; display: flex; flex-wrap: wrap; gap: 10px; align-items: center; }}
  select, button, input {{ background: #21262d; color: #c9d1d9; border: 1px solid #30363d; border-radius: 6px; padding: 4px 10px; cursor: pointer; }}
  .pills {{ display: flex; flex-wrap: wrap; gap: 6px; padding: 6px 16px; background: #161b22; border-bottom: 1px solid #30363d; }}
  .pill {{ background: #1f6feb22; color: #58a6ff; padding: 2px 8px; border-radius: 12px; font-size: 12px; text-decoration: none; }}
  .workspace {{ display: flex; flex: 1; overflow: hidden; }}
  .code-pane {{ flex: 1; overflow: auto; padding: 12px 0; }}
  .line {{ display: flex; padding: 0 16px; line-height: 1.45; font-size: 13px; white-space: pre; }}
  .line:target {{ background: #bb800933; }}
  .line.added {{ border-left: 3px solid #3fb950; background: #2ea04315; }}
  .line.arch-hw {{ border-left: 3px solid #d29922; background: #d2992218; }}
  .lno {{ width: 52px; color: #6e7681; text-decoration: none; user-select: none; flex-shrink: 0; }}
  .sym {{ color: #79c0ff; cursor: pointer; }}
  .sym:hover {{ text-decoration: underline; }}
  .ipc {{ color: #ff7b72; font-weight: bold; cursor: pointer; }}
  .inc {{ color: #a5d6ff; text-decoration: underline; }}
  #xref-modal {{ display: none; position: fixed; bottom: 16px; right: 24px; width: 460px; max-height: 55vh; overflow: auto; background: #161b22; border: 1px solid #58a6ff; border-radius: 8px; padding: 12px; z-index: 50; box-shadow: 0 8px 24px #000000aa; }}
  #notes-drawer {{ width: 350px; background: #161b22; border-left: 1px solid #30363d; padding: 12px; display: none; flex-direction: column; gap: 8px; overflow-y: auto; }}
  textarea {{ flex: 1; min-height: 150px; background: #0d1117; color: #c9d1d9; border: 1px solid #30363d; border-radius: 6px; padding: 8px; font-family: sans-serif; }}
  .drop-zone {{ border: 1px dashed #58a6ff; border-radius: 6px; padding: 10px; text-align: center; font-size: 12px; color: #8b949e; }}
</style>
</head>
<body>
<header>
  <a href="{root_rel}index.html" style="color:#58a6ff;text-decoration:none;font-weight:bold;">Chromium Microkernel Explorer (Chromosomes 1 &amp; 2)</a>
  <select onchange="switchVersion(this.value)">{version_options}</select>
  <span>{path}</span>
  <button onclick="toggleNotes()">Notes &amp; PDF Drop-In</button>
</header>
<div class="pills">{pills_html}</div>
<div class="workspace">
  <div class="code-pane">{code_html}</div>
  <aside id="notes-drawer">
    <strong>Encrypted Notes &amp; Reference PDFs</strong>
    <small style="color:#8b949e;">Scope: {path} (AES-GCM stored in IndexedDB)</small>
    <input type="password" id="note-pass" placeholder="Set/Enter Vault Password">
    <select id="note-scope">
      <option value="file:{path}">File: {path}</option>
      <option value="mod:{module_dir}">Module: {module_dir}/</option>
    </select>
    <textarea id="note-text" placeholder="Write PartitionAlloc, SequenceManager, Mojo, seccomp, Site Isolation, or QUIC notes here..."></textarea>
    <div class="drop-zone">
      Drop or attach PDFs / Diagrams:
      <input type="file" id="note-file" accept=".pdf,image/*" multiple style="margin-top:6px;width:100%;">
    </div>
    <div style="display:flex;gap:6px;">
      <button onclick="saveVault()" style="border-color:#3fb950;color:#3fb950;">Encrypt &amp; Save</button>
      <button onclick="loadVault()">Decrypt &amp; Load</button>
    </div>
    <div id="attachments-list"></div>
  </aside>
</div>
<div id="xref-modal"></div>
<script src="{root_rel}{tag}/xref_index.js"></script>
<script>
const ROOT_REL = "{root_rel}";
const CUR_TAG = "{tag}";
const CUR_PATH = "{path}";

function switchVersion(newTag) {{
  window.location.href = ROOT_REL + newTag + "/" + CUR_PATH + ".html";
}}

function showXref(sym) {{
  const data = window.XREF_INDEX && window.XREF_INDEX[sym];
  if (!data) return;
  const box = document.getElementById("xref-modal");
  let html = `<div style="display:flex;justify-content:space-between;"><strong>${{sym}}</strong><button onclick="this.parentElement.parentElement.style.display='none'">✕</button></div>`;
  html += `<div style="color:#3fb950;margin-top:6px;">Definitions (${{data.defs.length}})</div>`;
  data.defs.forEach(([f, l]) => {{
    html += `<div><a style="color:#58a6ff" href="${{ROOT_REL}}${{CUR_TAG}}/${{f}}.html#L${{l}}">${{f}}:${{l}}</a></div>`;
  }});
  html += `<div style="color:#d29922;margin-top:6px;">References (${{data.refs.length}})</div>`;
  data.refs.forEach(([f, l]) => {{
    html += `<div><a style="color:#c9d1d9" href="${{ROOT_REL}}${{CUR_TAG}}/${{f}}.html#L${{l}}">${{f}}:${{l}}</a></div>`;
  }});
  box.innerHTML = html;
  box.style.display = "block";
}}

function toggleNotes() {{
  const d = document.getElementById("notes-drawer");
  d.style.display = d.style.display === "none" ? "flex" : "none";
}}
