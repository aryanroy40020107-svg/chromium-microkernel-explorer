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
function openDB() {{
  return new Promise((res, rej) => {{
    const req = indexedDB.open("ChromiumMicrokernelVault", 1);
    req.onupgradeneeded = () => req.result.createObjectStore("notes");
    req.onsuccess = () => res(req.result);
    req.onerror = () => rej(req.error);
  }});
}}

async function deriveKey(password, salt) {{
  const enc = new TextEncoder();
  const baseKey = await crypto.subtle.importKey("raw", enc.encode(password), "PBKDF2", false, ["deriveKey"]);
  return crypto.subtle.deriveKey(
    {{ name: "PBKDF2", salt, iterations: 100000, hash: "SHA-256" }},
    baseKey,
    {{ name: "AES-GCM", length: 256 }},
    false,
    ["encrypt", "decrypt"]
  );
}}

async function saveVault() {{
  const pass = document.getElementById("note-pass").value;
  if (!pass) return alert("Enter a password first to lock your notes/PDFs.");
  const scope = document.getElementById("note-scope").value;
  const text = document.getElementById("note-text").value;
  const files = document.getElementById("note-file").files;
  const attachments = [];
  for (const f of files) {{
    const buf = await f.arrayBuffer();
    attachments.push({{ name: f.name, type: f.type, bytes: Array.from(new Uint8Array(buf)) }});
  }}
  const payload = JSON.stringify({{ text, attachments }});
  const salt = crypto.getRandomValues(new Uint8Array(16));
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const key = await deriveKey(pass, salt);
  const cipher = await crypto.subtle.encrypt({{ name: "AES-GCM", iv }}, key, new TextEncoder().encode(payload));
  const db = await openDB();
  const tx = db.transaction("notes", "readwrite");
  tx.objectStore("notes").put({{ salt: Array.from(salt), iv: Array.from(iv), cipher: Array.from(new Uint8Array(cipher)) }}, scope);
  alert("Encrypted & saved locally!");
}}

async function loadVault() {{
  const pass = document.getElementById("note-pass").value;
  if (!pass) return alert("Enter your vault password.");
  const scope = document.getElementById("note-scope").value;
  const db = await openDB();
  const tx = db.transaction("notes", "readonly");
  const req = tx.objectStore("notes").get(scope);
  req.onsuccess = async () => {{
    if (!req.result) return alert("No saved notes or PDFs for this scope yet.");
    try {{
      const key = await deriveKey(pass, new Uint8Array(req.result.salt));
      const plain = await crypto.subtle.decrypt(
        {{ name: "AES-GCM", iv: new Uint8Array(req.result.iv) }},
        key,
        new Uint8Array(req.result.cipher)
      );
      const data = JSON.parse(new TextDecoder().decode(plain));
      document.getElementById("note-text").value = data.text || "";
      const list = document.getElementById("attachments-list");
      list.innerHTML = "";
      (data.attachments || []).forEach(att => {{
        const blob = new Blob([new Uint8Array(att.bytes)], {{ type: att.type }});
        const url = URL.createObjectURL(blob);
        list.innerHTML += `<div><a style="color:#58a6ff" href="${{url}}" target="_blank">${{att.name}}</a></div>`;
      }});
    }} catch (e) {{
      alert("Wrong password or corrupted vault data.");
    }}
  }};
}}
</script>
</body>
</html>
"""


def main():
    repos_root = pathlib.Path(sys.argv[1])
    out_dir = pathlib.Path(sys.argv[2])
    out_dir.mkdir(parents=True, exist_ok=True)

    version_files = {}
    for v in VERSION_META:
        tag = v["tag"]
        print(f"Scanning {tag}...")
        version_files[tag] = scan_dir(repos_root / tag)

    prev_files = {}
    for v in VERSION_META:
        tag = v["tag"]
        files = version_files[tag]
        if not files:
            continue
        print(f"Indexing & rendering {tag}...")
        all_paths = set(files.keys())
        xref, tooltips = index_version(files)
        known = set(xref.keys())

        tag_dir = out_dir / tag
        tag_dir.mkdir(parents=True, exist_ok=True)
        (tag_dir / "xref_index.js").write_text("window.XREF_INDEX = " + json.dumps(xref) + ";", encoding="utf-8")

        for path, text in files.items():
            prev_text = prev_files.get(path)
            added_lines = compute_added_lines(prev_text if prev_text != text else None, text)

            depth = len(pathlib.PurePosixPath(path).parts)
            root_rel = "../" * depth
            pills = []
            code_rows = []

            for idx, raw_line in enumerate(text.splitlines(), 1):
                m = CPP_FUNC_RE.match(raw_line)
                if m and m.group(1) not in IGNORE_WORDS and len(pills) < 12:
                    pills.append(f'<a class="pill" href="#L{idx}">{html.escape(m.group(1))}</a>')

                esc = html.escape(raw_line)
                inc_m = INCLUDE_RE.match(esc)
                if inc_m:
                    target = resolve_include(inc_m.group(3), path, all_paths)
                    if target:
                        rel_href = os.path.relpath(f"{tag}/{target}.html", f"{tag}/{pathlib.PurePosixPath(path).parent}").replace("\\", "/")
                        rendered_line = f'{inc_m.group(1)}{inc_m.group(2)}<a class="inc" href="{rel_href}">{inc_m.group(3)}</a>{inc_m.group(4)}'
                    else:
                        rendered_line = esc
                else:
                    def repl(m):
                        w = m.group(1)
                        if w in CORE_PRIMITIVES:
                            return f'<span class="ipc" onclick="showXref(\'{w}\')">{w}</span>'
                        if w in known:
                            tip = html.escape(tooltips.get(w, ""), quote=True)
                            return f'<span class="sym" title="{tip}" onclick="showXref(\'{w}\')">{w}</span>'
                        return w
                    rendered_line = re.sub(r"\b([a-zA-Z_]\w*)\b", repl, esc)

                if ARCH_IFDEF_RE.match(raw_line):
                    cls = "line arch-hw"
                elif idx in added_lines:
                    cls = "line added"
                else:
                    cls = "line"
                code_rows.append(f'<div class="{cls}" id="L{idx}"><a class="lno" href="#L{idx}">{idx}</a><span>{rendered_line}</span></div>')

            ver_opts = "".join(f'<option value="{ver}" {"selected" if ver == tag else ""}>{ver}</option>' for ver in VERSIONS if version_files.get(ver))
            mod_dir = str(pathlib.PurePosixPath(path).parent)
            out_file = tag_dir / f"{path}.html"
            out_file.parent.mkdir(parents=True, exist_ok=True)
            out_file.write_text(
                HTML_TEMPLATE.format(
                    tag=tag, path=path, root_rel=root_rel, version_options=ver_opts,
                    pills_html="".join(pills), code_html="\n".join(code_rows), module_dir=mod_dir
                ),
                encoding="utf-8"
            )
        prev_files = files

        quick_links = "".join(
            f'<li><a href="{sf}.html" style="color:#58a6ff;">{sf}</a></li>'
            for sf in v["start_files"] if sf in all_paths
        )
        file_list = "".join(f'<li><a href="{p}.html" style="color:#c9d1d9;">{p}</a></li>' for p in sorted(files))
        (out_dir / tag / "index.html").write_text(
            f'<body style="background:#0d1117;color:#c9d1d9;font-family:monospace;padding:20px;">'
            f'<p><a href="../index.html" style="color:#58a6ff;">&larr; All Chromium Microkernel Milestones</a></p>'
            f'<h2>{tag} — {v["era"]}</h2>'
            f'<p style="color:#8b949e;">{v["notes"]}</p>'
            f'<h3 style="color:#3fb950;">Start Here (Core Architecture Files)</h3><ul>{quick_links}</ul>'
            f'<h3>All Indexed Files ({len(files)})</h3><ul>{file_list}</ul></body>',
            encoding="utf-8"
        )

    rows = []
    for v in VERSION_META:
        tag = v["tag"]
        count = len(version_files[tag])
        if not count:
            continue
        start_html = "<br>".join(
            f'<a href="{tag}/{sf}.html" style="color:#79c0ff;font-size:12px;">{pathlib.PurePosixPath(sf).name}</a>'
            for sf in v["start_files"] if sf in version_files[tag]
        )
        rows.append(
            f'<tr style="border-bottom:1px solid #30363d;">'
            f'<td style="padding:12px;"><a href="{tag}/index.html" style="color:#58a6ff;font-weight:bold;">{tag}</a></td>'
            f'<td style="padding:12px;color:#3fb950;">{v["era"]}</td>'
            f'<td style="padding:12px;"><a href="https://github.com" style="color:#a5d6ff;" target="_blank">chromium/chromium</a></td>'
            f'<td style="padding:12px;">{count} files</td>'
            f'<td style="padding:12px;">{start_html}</td>'
            f'<td style="padding:12px;color:#8b949e;font-family:sans-serif;">{v["notes"]}</td>'
            f'</tr>'
        )

    latest_tag = next((v["tag"] for v in reversed(VERSION_META) if version_files.get(v["tag"])), "")
    hw_rows = "".join(
        f'<tr style="border-bottom:1px solid #30363d;">'
        f'<td style="padding:10px;"><a href="{latest_tag}/{hp}.html" style="color:#ff7b72;">{hp}</a></td>'
        f'<td style="padding:10px;color:#d29922;">{desc}</td>'
        f'</tr>'
        for hp, desc in MACHINE_HOTSPOTS if latest_tag and hp in version_files.get(latest_tag, {})
    )

    front_html = f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<title>Chromium Microkernel &amp; Browser Kernel Explorer (Genes #1–#11)</title>
<style>
  body {{ background: #0d1117; color: #c9d1d9; font-family: ui-monospace, SFMono-Regular, Menlo, monospace; padding: 32px; max-width: 1260px; margin: auto; }}
  h1, h2 {{ color: #f0f6fc; }}
  table {{ width: 100%; border-collapse: collapse; margin-top: 16px; background: #161b22; border: 1px solid #30363d; border-radius: 8px; overflow: hidden; }}
  th {{ text-align: left; padding: 12px; background: #21262d; color: #f0f6fc; border-bottom: 1px solid #30363d; }}
</style>
</head>
<body>
  <h1>Chromium Microkernel &amp; Browser Kernel Explorer (Chromosomes 1 &amp; 2)</h1>
  <p style="color:#8b949e;font-family:sans-serif;line-height:1.6;">
    Covers Chromium's OS-grade foundation &amp; kernel: <code>PartitionAlloc</code> (MiraclePtr), <code>SequenceManager</code>, <code>Mojo IPC</code>, <code>seccomp-bpf</code> Sandbox, <code>Site Isolation</code>, <code>QUIC/HTTP3</code>, and origin-partitioned <code>Storage</code>.
  </p>
  <table>
    <thead>
      <tr>
        <th>Milestone</th>
        <th>Architectural Era</th>
        <th>Repository</th>
        <th>Indexed Files</th>
        <th>Start Here</th>
        <th>Key Breakthroughs</th>
      </tr>
    </thead>
    <tbody>{"".join(rows)}</tbody>
  </table>

  <h2 style="margin-top:32px;color:#ff7b72;">Machine-Specific &amp; OS-Dependent Hotspots ({latest_tag})</h2>
  <table>
    <thead>
      <tr><th>Hardware / OS Boundary File</th><th>Architectural Base &amp; Role</th></tr>
    </thead>
    <tbody>{hw_rows}</tbody>
  </table>
</body>
</html>"""
    (out_dir / "index.html").write_text(front_html, encoding="utf-8")


if __name__ == "__main__":
    main()

