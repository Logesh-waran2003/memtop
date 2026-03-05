#!/usr/bin/env python3
"""
memtop — Hierarchical RAM monitor

Usage:
    memtop             # Live TUI — scroll ↑↓, Enter on app for details, q to quit
    memtop --once      # Snapshot and exit
    memtop -i 5        # Refresh every 5s (default: 3)
    memtop --top 30    # Show top 30 apps
"""

import psutil
import subprocess
import json
import time
import os
import re
import urllib.request
from collections import defaultdict, Counter

from rich.console import Console, Group
from rich.table import Table
from rich.panel import Panel
from rich.text import Text
from rich import box
from rich.align import Align

# ──────────────────────────── helpers ──────────────────────────────────────

def fmt(b: int) -> str:
    if b >= 1 << 30: return f"{b/(1<<30):.2f} GB"
    if b >= 1 << 20: return f"{b/(1<<20):.1f} MB"
    if b >= 1 << 10: return f"{b/(1<<10):.0f} KB"
    return f"{b} B"

def bar_text(used: int, total: int, w: int = 20) -> Text:
    pct = min(used / total, 1.0) if total else 0
    filled = int(pct * w)
    c = "red" if pct > 0.8 else "yellow" if pct > 0.5 else "green"
    t = Text()
    t.append("█" * filled, style=c)
    t.append("░" * (w - filled), style="dim " + c)
    t.append(f" {pct*100:4.1f}%")
    return t

def bar_str(used: int, total: int, w: int = 14) -> str:
    pct = min(used / total, 1.0) if total else 0
    filled = int(pct * w)
    c = "red" if pct > 0.8 else "yellow" if pct > 0.5 else "green"
    return f"[{c}]{'█'*filled}{'░'*(w-filled)}[/{c}] {pct*100:4.1f}%"

def acol(b: int, total: int) -> str:
    pct = b / total if total else 0
    if pct > 0.12: return "bold red"
    if pct > 0.05: return "bold yellow"
    if pct > 0.01: return "cyan"
    return "white"

def short_cmd(cmdline: list[str], name: str, maxlen: int = 28) -> str:
    if not cmdline:
        return name
    base = os.path.basename(cmdline[0])
    if base in ("python3", "python", "node", "ruby", "perl", "java"):
        for arg in cmdline[1:]:
            if arg and not arg.startswith("-") and ("/" in arg or "." in arg):
                return f"{base} {os.path.basename(arg)}"[:maxlen]
    return base[:maxlen]

def time_ago(create_time: float) -> str:
    e = time.time() - create_time
    if e < 60:   return f"{int(e)}s"
    if e < 3600: return f"{int(e/60)}m"
    if e < 86400: return f"{int(e/3600)}h"
    return f"{int(e/86400)}d"

def get_cwd(pid: int) -> str:
    try:
        cwd = os.readlink(f"/proc/{pid}/cwd")
        return cwd.replace(os.path.expanduser("~"), "~")
    except Exception:
        return "?"


# ──────────────────────────── process tree ─────────────────────────────────

class PTree:
    def __init__(self):
        self.p: dict[int, dict] = {}
        self.ch: dict[int, list[int]] = defaultdict(list)
        self.scan()

    def scan(self):
        self.p.clear()
        self.ch.clear()
        for proc in psutil.process_iter(
            ["pid", "ppid", "name", "cmdline", "memory_info", "exe", "create_time"]
        ):
            try:
                inf = proc.info
                if inf.get("memory_info"):
                    self.p[inf["pid"]] = inf
            except (psutil.NoSuchProcess, psutil.AccessDenied):
                pass
        for pid, inf in self.p.items():
            pp = inf.get("ppid") or 0
            if pp and pp in self.p:
                self.ch[pp].append(pid)

    def rss(self, pid: int) -> int:
        inf = self.p.get(pid)
        return inf["memory_info"].rss if inf and inf.get("memory_info") else 0

    def desc(self, pid: int) -> set[int]:
        out: set[int] = set()
        stack = [pid]
        while stack:
            for c in self.ch.get(stack.pop(), []):
                if c not in out:
                    out.add(c); stack.append(c)
        return out

    def tree_rss(self, pid: int) -> int:
        return self.rss(pid) + sum(self.rss(d) for d in self.desc(pid))

    def top_by_mem(self, pid: int, n: int = 4) -> list[dict]:
        rows = []
        for p in self.desc(pid) | {pid}:
            inf = self.p.get(p)
            if inf:
                rows.append({"pid": p, "name": inf.get("name", "?"),
                             "memory": self.rss(p),
                             "cmdline": inf.get("cmdline") or []})
        rows.sort(key=lambda x: x["memory"], reverse=True)
        return rows[:n]

    def app_totals(self) -> list[dict]:
        agg: dict[str, int] = defaultdict(int)
        cnt: dict[str, int] = defaultdict(int)
        for pid, inf in self.p.items():
            name = inf.get("name") or "?"
            agg[name] += self.rss(pid)
            cnt[name] += 1
        out = [{"name": k, "count": cnt[k], "total": v}
               for k, v in agg.items() if v > 0]
        out.sort(key=lambda x: x["total"], reverse=True)
        return out

    def find_pane(self, pid: int, pane_map: dict) -> dict | None:
        """Walk up the parent chain to find which tmux pane a PID lives in."""
        current, visited = pid, set()
        while current and current not in visited:
            if current in pane_map:
                return pane_map[current]
            visited.add(current)
            inf = self.p.get(current)
            if not inf:
                break
            current = inf.get("ppid") or 0
        return None


# ──────────────────────────── tmux ─────────────────────────────────────────

def get_tmux_data(ptree: PTree) -> dict | None:
    try:
        res = subprocess.run(
            ["tmux", "list-panes", "-a", "-F",
             "#{session_name}\t#{window_index}\t#{window_name}"
             "\t#{pane_id}\t#{pane_index}\t#{pane_pid}"
             "\t#{pane_current_command}\t#{pane_active}"],
            capture_output=True, text=True, timeout=3,
        )
        if res.returncode != 0:
            return None
    except (FileNotFoundError, subprocess.TimeoutExpired):
        return None

    sessions: dict[str, dict] = {}
    pane_map: dict[int, dict] = {}   # pane_pid → pane_info

    for line in res.stdout.strip().splitlines():
        parts = line.split("\t")
        if len(parts) < 7:
            continue
        try:
            sess     = parts[0]
            win_idx  = int(parts[1])
            win_name = parts[2]
            pane_id  = parts[3]          # %N global ID
            pane_idx = int(parts[4])
            pane_pid = int(parts[5])
            cur_cmd  = parts[6]
            active   = parts[7].strip() == "1" if len(parts) > 7 else False
        except (ValueError, IndexError):
            continue

        mem  = ptree.tree_rss(pane_pid)
        top  = ptree.top_by_mem(pane_pid, 4)
        info = dict(session=sess, win_idx=win_idx, win_name=win_name,
                    pane_id=pane_id, pane_idx=pane_idx, pid=pane_pid,
                    memory=mem, cmd=cur_cmd, active=active, top=top)

        pane_map[pane_pid] = info

        if sess not in sessions:
            sessions[sess] = {"windows": {}}
        wk = (win_idx, win_name)
        wins = sessions[sess]["windows"]
        if wk not in wins:
            wins[wk] = {"panes": [], "memory": 0}
        wins[wk]["panes"].append(info)
        wins[wk]["memory"] += mem

    return {"sessions": sessions, "pane_map": pane_map} if sessions else None


def render_tmux(data: dict, total_ram: int) -> Panel:
    pieces = []
    for sess_name, sess_data in sorted(data["sessions"].items()):
        wins = sess_data["windows"]
        sess_total = sum(w["memory"] for w in wins.values())
        num_panes  = sum(len(w["panes"]) for w in wins.values())

        hdr = Text()
        hdr.append(f"\n  Session  ", style="dim")
        hdr.append(sess_name, style="bold magenta")
        hdr.append("   total: ")
        hdr.append(fmt(sess_total), style="bold cyan")
        hdr.append(f"  ({len(wins)} windows, {num_panes} panes)", style="dim")

        t = Table(box=box.SIMPLE_HEAD, show_header=True,
                  header_style="bold", padding=(0, 1))
        t.add_column("#",      max_width=3,  justify="right")
        t.add_column("Window", max_width=10, no_wrap=True)
        t.add_column("Pane",   max_width=5,  justify="center")  # %N ID
        t.add_column("Shell",  max_width=8,  no_wrap=True)
        t.add_column("RAM",    max_width=9,  justify="right")
        t.add_column("Top process (RAM)", min_width=20, no_wrap=True)

        def top_label(proc: dict, indent: str = "") -> str:
            name = short_cmd(proc["cmdline"], proc["name"], 16)
            return f"{indent}[cyan]{name}[/cyan] [dim]{fmt(proc['memory'])}[/dim]"

        for (win_idx, win_name), win in sorted(wins.items()):
            for pane in win["panes"]:
                c   = acol(pane["memory"], total_ram)
                dot = "[green]●[/green]" if pane["active"] else "[dim]○[/dim]"
                top = pane["top"]
                t.add_row(
                    f"[bold]{win_idx}[/bold]",
                    win_name[:10],
                    f"{dot}{pane['pane_id']}",   # ●%12 or ○%7
                    f"[bold]{pane['cmd'][:8]}[/bold]",
                    f"[{c}]{fmt(pane['memory'])}[/{c}]",
                    top_label(top[0]) if top else "",
                )
                for sub in top[1:3]:
                    if sub["memory"] >= 10 << 20:
                        t.add_row("", "", "", "", "", top_label(sub, "  ↳ "))

        pieces += [hdr, t]

    return Panel(Group(*pieces), title="[bold green]  tmux [/bold green]",
                 box=box.ROUNDED, padding=(0, 1))


# ──────────────────────────── chrome / brave ───────────────────────────────

CHROME_EXE = {
    "chrome", "chromium", "chromium-browser", "google-chrome",
    "brave", "brave-browser", "msedge", "microsoft-edge", "vivaldi", "opera",
}
CHROME_LABEL = {
    "chrome": "Google Chrome", "chromium": "Chromium",
    "chromium-browser": "Chromium", "google-chrome": "Google Chrome",
    "brave": "Brave", "brave-browser": "Brave",
    "msedge": "Edge", "microsoft-edge": "Edge",
    "vivaldi": "Vivaldi", "opera": "Opera",
}

def _is_browser(inf: dict) -> bool:
    name = (inf.get("name") or "").lower().strip()
    exe  = os.path.basename((inf.get("exe") or "")).lower()
    return name in CHROME_EXE or exe in CHROME_EXE

def _proc_type(cs: str) -> str:
    for flag, label in [
        ("--type=renderer", "Renderer"), ("--type=gpu-process", "GPU"),
        ("--type=utility",  "Utility"),  ("--type=zygote",      "Zygote"),
        ("--type=crashpad-handler", "Crashpad"), ("--type=broker", "Broker"),
    ]:
        if flag in cs: return label
    return "Browser" if "--type=" not in cs else "Other"

def _cdp_call(ws, method: str, params: dict | None = None, msg_id: int = 1) -> dict:
    import websocket as _ws  # noqa
    ws.send(json.dumps({"id": msg_id, "method": method,
                         **({"params": params} if params else {})}))
    for _ in range(30):
        resp = json.loads(ws.recv())
        if resp.get("id") == msg_id:
            return resp.get("result", {})
    return {}

def get_cdp_data() -> dict | None:
    for port in [9222, 9223, 9224, 9225]:
        try:
            with urllib.request.urlopen(
                f"http://localhost:{port}/json/version", timeout=1
            ) as r:
                version = json.loads(r.read())
        except Exception:
            continue

        bname = version.get("Browser", "Brave").split("/")[0]
        ws_url = version.get("webSocketDebuggerUrl")

        # Try WebSocket for window grouping
        if ws_url:
            try:
                import websocket
                ws = websocket.create_connection(ws_url, timeout=3)
                targets = _cdp_call(ws, "Target.getTargets", msg_id=1)
                pages = [t for t in targets.get("targetInfos", [])
                         if t.get("type") == "page"]

                windows: dict[int, list] = {}
                for i, tab in enumerate(pages):
                    try:
                        r = _cdp_call(ws, "Browser.getWindowForTarget",
                                      {"targetId": tab["targetId"]}, msg_id=i + 2)
                        win_id = r.get("windowId", 0)
                    except Exception:
                        win_id = 0
                    windows.setdefault(win_id, []).append(tab)

                ws.close()
                return {"windows": windows, "port": port,
                        "has_ws": True, "browser": bname}
            except ImportError:
                pass
            except Exception:
                pass

        # Fallback: HTTP tab list (no window grouping)
        try:
            with urllib.request.urlopen(
                f"http://localhost:{port}/json/list", timeout=1
            ) as r:
                tabs = [t for t in json.loads(r.read()) if t.get("type") == "page"]
                return {"windows": {0: tabs}, "port": port,
                        "has_ws": False, "browser": bname}
        except Exception:
            pass

    return None


def render_chrome(ptree: PTree, total_ram: int) -> Panel | None:
    # Collect process data
    procs = []
    for pid, inf in ptree.p.items():
        if not _is_browser(inf):
            continue
        cl = inf.get("cmdline") or []
        if not cl:
            continue
        cs = " ".join(cl)
        pt = _proc_type(cs)
        cid = None
        m = re.search(r"--renderer-client-id=(\d+)", cs)
        if m:
            cid = int(m.group(1))
        exe_name = (inf.get("name") or "").lower()
        procs.append({"pid": pid, "type": pt, "memory": ptree.rss(pid),
                      "client_id": cid,
                      "display": CHROME_LABEL.get(exe_name, exe_name.title())})

    cdp = get_cdp_data()
    if not procs and not cdp:
        return None

    names = Counter(p["display"] for p in procs)
    browser_name = (names.most_common(1)[0][0] if names
                    else (cdp["browser"] if cdp else "Browser"))

    total_mem = sum(p["memory"] for p in procs)
    by_type: dict[str, list] = defaultdict(list)
    for p in procs:
        by_type[p["type"]].append(p)
    by_type["Renderer"].sort(key=lambda x: x["memory"], reverse=True)
    renderers = by_type["Renderer"]

    # Header
    hdr = Text()
    hdr.append("  Total: ", style="dim")
    hdr.append(fmt(total_mem), style="bold cyan")
    hdr.append(f"  ({len(procs)} processes)", style="dim")
    if cdp:
        n_tabs = sum(len(v) for v in cdp["windows"].values())
        n_wins = len(cdp["windows"])
        mode   = "CDP+WebSocket" if cdp["has_ws"] else "CDP"
        hdr.append(
            f"  ● {mode} · {n_tabs} tabs across {n_wins} window{'s' if n_wins > 1 else ''}",
            style="green")
    else:
        hdr.append(
            "  ● No CDP — launch browser with --remote-debugging-port=9222",
            style="dim yellow")

    pieces = [hdr]

    if cdp:
        # ── Tabs grouped by window ──
        for win_num, (win_id, tabs) in enumerate(cdp["windows"].items(), 1):
            win_hdr = Text()
            win_hdr.append(f"\n  Window {win_num}", style="bold white")
            win_hdr.append(f"  ({len(tabs)} tabs)", style="dim")
            pieces.append(win_hdr)

            t = Table(box=box.SIMPLE_HEAD, show_header=False, padding=(0, 1))
            t.add_column("Tab",   max_width=8)
            t.add_column("RAM",   justify="right", max_width=10)
            t.add_column("Title / URL", min_width=28, no_wrap=True)

            for i, tab in enumerate(tabs):
                title  = (tab.get("title") or "")[:50]
                url    = tab.get("url", "")
                domain = re.sub(r"https?://([^/]+).*", r"\1", url) \
                         if url.startswith("http") else ""
                mem_s  = f"[dim]{fmt(renderers[i]['memory'])}[/dim]" \
                         if i < len(renderers) else ""
                label  = f"[green]{title}[/green]" if title else f"[dim]{url[:50]}[/dim]"
                if domain and domain not in title:
                    label += f" [dim]({domain})[/dim]"
                t.add_row(f"  [cyan]{i+1:>2}[/cyan]", mem_s, label)

            pieces.append(t)

        # ── Background process summary ──
        bg_mem = sum(p["memory"] for ptype in ["Browser", "GPU", "Utility", "Zygote", "Crashpad", "Other"]
                     for p in by_type.get(ptype, []))
        if bg_mem:
            bg = Text()
            bg.append(f"\n  Background  ", style="dim")
            bg.append(fmt(bg_mem), style="dim cyan")
            bg.append("  (browser process, GPU, utilities)", style="dim")
            pieces.append(bg)

    else:
        # ── No CDP: flat renderer list ──
        t = Table(box=box.SIMPLE_HEAD, show_header=True,
                  header_style="bold blue", padding=(0, 1))
        t.add_column("Type",   min_width=11)
        t.add_column("PID",    justify="right", width=8)
        t.add_column("RAM",    justify="right", width=10)
        t.add_column("% RAM",  justify="right", width=6)

        for p in by_type.get("Browser", []):
            c = acol(p["memory"], total_ram)
            t.add_row("[bold white]Browser[/bold white]", str(p["pid"]),
                      f"[{c}]{fmt(p['memory'])}[/{c}]",
                      f"{p['memory']/total_ram*100:.1f}%")
        for i, p in enumerate(renderers):
            c = acol(p["memory"], total_ram)
            t.add_row(f"  [cyan]Tab {i+1:>2}[/cyan]", str(p["pid"]),
                      f"[{c}]{fmt(p['memory'])}[/{c}]",
                      f"{p['memory']/total_ram*100:.1f}%")
        for ptype in ["GPU", "Utility", "Zygote"]:
            lst = by_type.get(ptype, [])
            if lst:
                m = sum(x["memory"] for x in lst)
                t.add_row(f"[dim]{ptype}[/dim]", f"[dim]{len(lst)}×[/dim]",
                          f"[dim]{fmt(m)}[/dim]", f"[dim]{m/total_ram*100:.1f}%[/dim]")
        pieces.append(t)

    return Panel(Group(*pieces),
                 title=f"[bold blue]  {browser_name} [/bold blue]",
                 box=box.ROUNDED, padding=(0, 1))


# ──────────────────────────── static sections ───────────────────────────────

def render_sysheader(mem, title_extra: str = "") -> Panel:
    used = mem.total - mem.available
    t = Text()
    t.append("  RAM  ", style="bold white on blue")
    t.append("  Used: ")
    t.append(fmt(used), style="bold cyan")
    t.append("  /  ")
    t.append(fmt(mem.total), style="bold white")
    t.append("    ")
    t.append_text(bar_text(used, mem.total, 28))
    t.append("    Free: ")
    t.append(fmt(mem.available), style="bold green")
    swap = psutil.swap_memory()
    if swap.total:
        t.append("    Swap: ")
        t.append(fmt(swap.used), style="yellow" if swap.percent > 20 else "dim")
        t.append(f"/{fmt(swap.total)}", style="dim")
    return Panel(t, title=title_extra, box=box.SIMPLE_HEAD, padding=(0, 1))

def apps_panel(groups: list[dict], total_ram: int, top_n: int = 20) -> Panel:
    t = Table(box=box.SIMPLE_HEAD, show_header=True,
              header_style="bold magenta", padding=(0, 1))
    t.add_column("App",   min_width=20, max_width=26, no_wrap=True)
    t.add_column("N",     justify="right", max_width=4, no_wrap=True, style="dim")
    t.add_column("RAM",   justify="right", min_width=8, max_width=9, no_wrap=True)
    t.add_column("Usage", min_width=22, no_wrap=True)
    for g in groups[:top_n]:
        c = acol(g["total"], total_ram)
        t.add_row(f"[{c}]{g['name']}[/{c}]", str(g["count"]),
                  f"[{c}]{fmt(g['total'])}[/{c}]",
                  bar_str(g["total"], total_ram, 14))
    return Panel(t, title="[bold] All Apps [/bold]",
                 box=box.ROUNDED, padding=(0, 1))


# ──────────────────────────── textual TUI ──────────────────────────────────

def build_tui(interval: float, top_n: int):
    from textual.app import App, ComposeResult
    from textual.widgets import Static, Footer, DataTable, Label, Collapsible
    from textual.containers import VerticalScroll, Vertical
    from textual.screen import ModalScreen

    SPIN = ["⠋", "⠙", "⠹", "⠸", "⠼", "⠴", "⠦", "⠧", "⠇", "⠏"]

    # ── Detail modal ────────────────────────────────────────────────────────

    class DetailScreen(ModalScreen):
        CSS = """
        DetailScreen { align: center middle; }
        #dbox {
            width: 94%; height: 88%;
            background: $surface;
            border: heavy $primary;
            padding: 1 2;
        }
        #dtitle { text-align: center; padding: 0 0 1 0; color: $text; }
        #dtable { height: 1fr; }
        #dhint  { text-align: center; color: $text-muted; padding: 1 0 0 0; }
        """
        BINDINGS = [("escape", "dismiss", "Close")]

        def __init__(self, app_name: str, ptree: PTree, pane_map: dict,
                     total_ram: int):
            super().__init__()
            self._name      = app_name
            self._ptree     = ptree
            self._pane_map  = pane_map
            self._total_ram = total_ram

        def compose(self) -> ComposeResult:
            with Vertical(id="dbox"):
                yield Label(id="dtitle")
                yield DataTable(id="dtable", cursor_type="row")
                yield Label("[dim]↑↓ navigate   Esc close[/dim]", id="dhint")

        def on_mount(self) -> None:
            ptree    = self._ptree
            pane_map = self._pane_map

            procs = [(pid, inf) for pid, inf in ptree.p.items()
                     if inf.get("name") == self._name]
            procs.sort(key=lambda x: ptree.rss(x[0]), reverse=True)

            total = sum(ptree.rss(pid) for pid, _ in procs)
            self.query_one("#dtitle", Label).update(
                f"[bold cyan]{self._name}[/bold cyan]"
                f"  [dim]{len(procs)} process{'es' if len(procs) > 1 else ''}"
                f"  ·  {fmt(total)} total[/dim]"
            )

            t = self.query_one("#dtable", DataTable)
            t.add_columns("PID", "RAM", "Started", "tmux pane", "CWD", "Command")

            for pid, inf in procs:
                mem = ptree.rss(pid)
                c   = acol(mem, self._total_ram)

                # tmux location
                pane = ptree.find_pane(pid, pane_map)
                if pane:
                    dot  = "●" if pane["active"] else "○"
                    tloc = (f"{pane['session']}:"
                            f"win{pane['win_idx']}:"
                            f"{pane['pane_id']} {dot}")
                else:
                    tloc = "—"

                # started
                try:
                    started = time_ago(psutil.Process(pid).create_time())
                except Exception:
                    started = "?"

                # cwd + command
                cwd = get_cwd(pid)
                cl  = inf.get("cmdline") or []
                cmd = " ".join(cl)[:70] if cl else inf.get("name", "?")

                t.add_row(
                    str(pid),
                    f"[{c}]{fmt(mem)}[/{c}]",
                    started,
                    tloc,
                    cwd[-32:] if len(cwd) > 32 else cwd,
                    cmd,
                )

    # ── Main app ─────────────────────────────────────────────────────────────

    class MemTopApp(App):
        CSS = """
        VerticalScroll { height: 1fr; }
        Static         { width: 100%; }
        Collapsible    { margin-bottom: 0; }
        DataTable      { height: auto; max-height: 28; }
        """
        BINDINGS = [
            ("q", "quit",          "Quit"),
            ("r", "force_refresh", "Refresh now"),
        ]

        def __init__(self, interval: float, top_n: int):
            super().__init__()
            self.interval  = interval
            self.top_n     = top_n
            self.ptree     = PTree()
            self.pane_map: dict = {}
            self.total_ram = psutil.virtual_memory().total
            self.count     = 0
            self._sidx     = 0

        def compose(self) -> ComposeResult:
            with VerticalScroll():
                yield Static(id="sysheader")
                with Collapsible(title="All Apps", id="coll-apps"):
                    yield DataTable(id="apps-table", cursor_type="row")
                with Collapsible(title="Browser", id="coll-browser"):
                    yield Static(id="browser-body")
                with Collapsible(title="tmux", id="coll-tmux"):
                    yield Static(id="tmux-body")
            yield Footer()

        def on_mount(self) -> None:
            t = self.query_one("#apps-table", DataTable)
            t.add_columns("App", "N", "RAM", "Usage")
            self._do_refresh()
            self.set_interval(self.interval, self._do_refresh)

        def _do_refresh(self) -> None:
            self.ptree.scan()
            self.count += 1
            self._sidx = (self._sidx + 1) % len(SPIN)
            spin = SPIN[self._sidx]
            ts   = time.strftime("%H:%M:%S")

            mem = psutil.virtual_memory()
            self.total_ram = mem.total

            # ── System header ──
            hint = (f"[dim]{spin} #{self.count}  {ts}  —  "
                    f"q quit  r refresh  Enter = process details  ↑↓ scroll[/dim]")
            self.query_one("#sysheader", Static).update(
                render_sysheader(mem, hint))

            # ── All Apps (DataTable) ──
            groups = self.ptree.app_totals()
            table  = self.query_one("#apps-table", DataTable)
            table.clear()
            for g in groups[:self.top_n]:
                c = acol(g["total"], mem.total)
                table.add_row(
                    f"[{c}]{g['name']}[/{c}]",
                    str(g["count"]),
                    f"[{c}]{fmt(g['total'])}[/{c}]",
                    bar_str(g["total"], mem.total, 14),
                    key=g["name"],
                )
            grand_total = sum(g["total"] for g in groups)
            self.query_one("#coll-apps", Collapsible).title = (
                f"All Apps — {fmt(grand_total)} total  "
                f"[dim](Enter on any row for details)[/dim]")

            # ── tmux ──
            tmux_data = get_tmux_data(self.ptree)
            if tmux_data:
                self.pane_map = tmux_data["pane_map"]
                t_total = sum(
                    sum(w["memory"] for w in s["windows"].values())
                    for s in tmux_data["sessions"].values())
                n_sess = len(tmux_data["sessions"])
                self.query_one("#coll-tmux", Collapsible).title = (
                    f"tmux — {fmt(t_total)} total  "
                    f"[dim]({n_sess} session{'s' if n_sess > 1 else ''})[/dim]")
                self.query_one("#tmux-body", Static).update(
                    render_tmux(tmux_data, mem.total))
            else:
                self.pane_map = {}
                self.query_one("#coll-tmux",  Collapsible).title = "tmux — not running"
                self.query_one("#tmux-body",  Static).update("")

            # ── Browser ──
            browser = render_chrome(self.ptree, mem.total)
            if browser:
                b_procs = [inf for inf in self.ptree.p.values() if _is_browser(inf)]
                b_total = sum(self.ptree.rss(i["pid"]) for i in b_procs)
                self.query_one("#coll-browser", Collapsible).title = (
                    f"Browser — {fmt(b_total)} total")
                self.query_one("#browser-body", Static).update(browser)
            else:
                self.query_one("#coll-browser", Collapsible).title = (
                    "Browser — not running")
                self.query_one("#browser-body", Static).update("")

        def on_data_table_row_selected(self, event: DataTable.RowSelected) -> None:
            app_name = str(event.row_key.value)
            self.push_screen(
                DetailScreen(app_name, self.ptree, self.pane_map, self.total_ram))

        def action_force_refresh(self) -> None:
            self._do_refresh()

    return MemTopApp(interval, top_n)


# ──────────────────────────── --once mode ──────────────────────────────────

def print_once(top_n: int):
    console = Console()
    ptree   = PTree()
    mem     = psutil.virtual_memory()
    groups  = ptree.app_totals()

    tmux_data = get_tmux_data(ptree)
    parts: list = [
        render_sysheader(mem),
        apps_panel(groups, mem.total, top_n),
    ]
    browser = render_chrome(ptree, mem.total)
    if browser:
        parts.append(browser)
    if tmux_data:
        parts.append(render_tmux(tmux_data, mem.total))
    parts.append(Align.center(
        f"[dim] memtop snapshot · {time.strftime('%H:%M:%S')} [/dim]"))
    console.print(Group(*parts))


# ──────────────────────────── main ─────────────────────────────────────────

def main():
    import argparse
    ap = argparse.ArgumentParser(description="memtop — hierarchical RAM monitor")
    ap.add_argument("--once", "-1", action="store_true", help="Snapshot and exit")
    ap.add_argument("--interval", "-i", type=float, default=3.0,
                    help="Refresh interval seconds (default: 3)")
    ap.add_argument("--top", type=int, default=20,
                    help="Top N apps to show (default: 20)")
    args = ap.parse_args()

    if args.once:
        print_once(args.top)
    else:
        build_tui(args.interval, args.top).run()


if __name__ == "__main__":
    main()
