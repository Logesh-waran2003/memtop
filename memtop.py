#!/usr/bin/env python3
"""
memtop — Hierarchical RAM monitor

Shows RAM by app, Chrome tabs, tmux sessions/panes, and process trees.

Usage:
    memtop             # Live TUI (scroll with arrows/PgUp/PgDn, q to quit)
    memtop --once      # Print once and exit
    memtop -i 5        # Refresh every 5s (default: 3)
    memtop --top 30    # Show top 30 apps (default: 20)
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

def short_cmdline(cmdline: list[str], name: str, maxlen: int = 28) -> str:
    if not cmdline:
        return name
    base = os.path.basename(cmdline[0])
    if base in ("python3", "python", "node", "ruby", "perl", "java"):
        for arg in cmdline[1:]:
            if arg and not arg.startswith("-") and ("/" in arg or "." in arg):
                return f"{base} {os.path.basename(arg)}"[:maxlen]
    return base[:maxlen]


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
            ["pid", "ppid", "name", "cmdline", "memory_info", "exe"]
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

    def top_by_mem(self, pid: int, n: int = 5) -> list[dict]:
        all_pids = self.desc(pid) | {pid}
        rows = []
        for p in all_pids:
            inf = self.p.get(p)
            if inf:
                rows.append({
                    "pid": p,
                    "name": inf.get("name", "?"),
                    "memory": self.rss(p),
                    "cmdline": inf.get("cmdline") or [],
                })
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


# ──────────────────────────── chrome ───────────────────────────────────────

CHROME_EXE_NAMES = {
    "chrome", "chromium", "chromium-browser", "google-chrome",
    "brave", "brave-browser", "msedge", "microsoft-edge",
    "vivaldi", "opera",
}
CHROME_DISPLAY = {
    "chrome": "Google Chrome", "chromium": "Chromium",
    "chromium-browser": "Chromium", "google-chrome": "Google Chrome",
    "brave": "Brave", "brave-browser": "Brave",
    "msedge": "Edge", "microsoft-edge": "Edge",
    "vivaldi": "Vivaldi", "opera": "Opera",
}

def _is_chrome_proc(inf: dict) -> bool:
    name = (inf.get("name") or "").lower().strip()
    exe  = os.path.basename((inf.get("exe") or "")).lower()
    return name in CHROME_EXE_NAMES or exe in CHROME_EXE_NAMES

def _ptype(cs: str) -> str:
    for flag, label in [
        ("--type=renderer",         "Renderer"),
        ("--type=gpu-process",      "GPU"),
        ("--type=utility",          "Utility"),
        ("--type=zygote",           "Zygote"),
        ("--type=crashpad-handler", "Crashpad"),
        ("--type=broker",           "Broker"),
    ]:
        if flag in cs:
            return label
    return "Browser" if "--type=" not in cs else "Other"

def try_cdp() -> tuple[list | None, int | None]:
    for port in [9222, 9223, 9224, 9225]:
        try:
            with urllib.request.urlopen(
                f"http://localhost:{port}/json/list", timeout=0.5
            ) as r:
                return json.loads(r.read()), port
        except Exception:
            pass
    return None, None

def chrome_section(tree: PTree, total_ram: int) -> Panel | None:
    procs = []
    for pid, inf in tree.p.items():
        if not _is_chrome_proc(inf):
            continue
        cmdline = inf.get("cmdline") or []
        if not cmdline:
            continue
        cs = " ".join(cmdline)
        pt = _ptype(cs)
        cid = None
        m = re.search(r"--renderer-client-id=(\d+)", cs)
        if m:
            cid = int(m.group(1))
        exe_name = (inf.get("name") or "").lower()
        procs.append({"pid": pid, "type": pt, "memory": tree.rss(pid),
                      "client_id": cid,
                      "display": CHROME_DISPLAY.get(exe_name, exe_name.title())})

    if not procs:
        return None

    names = Counter(p["display"] for p in procs)
    browser_name = names.most_common(1)[0][0]
    cdp_tabs, cdp_port = try_cdp()
    total_chrome = sum(p["memory"] for p in procs)
    by_type: dict[str, list] = defaultdict(list)
    for p in procs:
        by_type[p["type"]].append(p)
    by_type["Renderer"].sort(key=lambda x: x["memory"], reverse=True)

    hdr = Text()
    hdr.append("  Total: ", style="dim")
    hdr.append(fmt(total_chrome), style="bold cyan")
    hdr.append(f"  ({len(procs)} processes)", style="dim")
    if cdp_tabs is not None:
        hdr.append(f"  ● CDP port {cdp_port} – tab names available", style="green")
    else:
        hdr.append("  ● No CDP  → launch browser with "
                   "--remote-debugging-port=9222 for tab names", style="dim yellow")

    t = Table(box=box.SIMPLE_HEAD, show_header=True,
              header_style="bold blue", padding=(0, 1))
    t.add_column("Type",    min_width=11)
    t.add_column("PID",     justify="right", width=8)
    t.add_column("RAM",     justify="right", width=10)
    t.add_column("of RAM",  justify="right", width=6)
    t.add_column("Tab / Info", min_width=28, no_wrap=True)

    def add_row(label, p, info=""):
        pct = p["memory"] / total_ram * 100
        c = acol(p["memory"], total_ram)
        t.add_row(label, str(p["pid"]),
                  f"[{c}]{fmt(p['memory'])}[/{c}]", f"{pct:.1f}%", info)

    for p in by_type.get("Browser", []):
        add_row("[bold white]Browser[/bold white]", p,
                "[dim]main process – handles all windows[/dim]")

    gpu_list = by_type.get("GPU", [])
    if gpu_list:
        gpu_mem = sum(x["memory"] for x in gpu_list)
        t.add_row("[yellow]GPU[/yellow]", f"[dim]{len(gpu_list)}×[/dim]",
                  f"[yellow]{fmt(gpu_mem)}[/yellow]",
                  f"{gpu_mem/total_ram*100:.1f}%", "")

    renderers = by_type.get("Renderer", [])
    if renderers:
        t.add_section()
        for i, p in enumerate(renderers):
            tab_info = ""
            if cdp_tabs and i < len(cdp_tabs):
                tab = cdp_tabs[i]
                title  = (tab.get("title") or "")[:45]
                url    = tab.get("url", "")
                domain = re.sub(r"https?://([^/]+).*", r"\1", url) if url.startswith("http") else ""
                tab_info = (f"[green]{title or domain}[/green]" +
                            (f" [dim]({domain})[/dim]" if domain and domain != title else ""))
            elif p["client_id"]:
                tab_info = f"[dim]renderer #{p['client_id']}[/dim]"
            add_row(f"  [cyan]Tab {i+1:>2}[/cyan]", p, tab_info)

    for ptype in ["Utility", "Zygote", "Crashpad", "Other"]:
        lst = by_type.get(ptype, [])
        if not lst:
            continue
        pt_mem = sum(x["memory"] for x in lst)
        t.add_row(f"[dim]{ptype}[/dim]", f"[dim]{len(lst)}×[/dim]",
                  f"[dim]{fmt(pt_mem)}[/dim]",
                  f"[dim]{pt_mem/total_ram*100:.1f}%[/dim]", "")

    return Panel(Group(hdr, t),
                 title=f"[bold blue]  {browser_name} [/bold blue]",
                 box=box.ROUNDED, padding=(0, 1))


# ──────────────────────────── tmux ─────────────────────────────────────────

def tmux_section(tree: PTree, total_ram: int) -> Panel | None:
    try:
        res = subprocess.run(
            ["tmux", "list-panes", "-a", "-F",
             "#{session_name}\t#{window_index}\t#{window_name}"
             "\t#{pane_index}\t#{pane_title}\t#{pane_pid}"
             "\t#{pane_current_command}\t#{pane_active}"],
            capture_output=True, text=True, timeout=3,
        )
        if res.returncode != 0:
            return None
    except (FileNotFoundError, subprocess.TimeoutExpired):
        return None

    sessions: dict[str, dict] = {}
    for line in res.stdout.strip().splitlines():
        parts = line.split("\t")
        if len(parts) < 7:
            continue
        try:
            sess    = parts[0]
            win_idx = int(parts[1])
            win_name = parts[2]
            pane_idx = int(parts[3])
            pane_pid = int(parts[5])
            cur_cmd  = parts[6]
            active   = parts[7].strip() == "1" if len(parts) > 7 else False
        except (ValueError, IndexError):
            continue

        mem       = tree.tree_rss(pane_pid)
        top_procs = tree.top_by_mem(pane_pid, 4)
        pane = dict(win_idx=win_idx, win_name=win_name,
                    pane_idx=pane_idx, pid=pane_pid,
                    memory=mem, cmd=cur_cmd, active=active, top=top_procs)

        if sess not in sessions:
            sessions[sess] = {"windows": {}}
        wk = (win_idx, win_name)
        wins = sessions[sess]["windows"]
        if wk not in wins:
            wins[wk] = {"panes": [], "memory": 0}
        wins[wk]["panes"].append(pane)
        wins[wk]["memory"] += mem

    if not sessions:
        return None

    pieces = []
    for sess_name, sess_data in sorted(sessions.items()):
        wins = sess_data["windows"]
        sess_total = sum(w["memory"] for w in wins.values())

        hdr = Text()
        hdr.append(f"\n  Session  ", style="dim")
        hdr.append(sess_name, style="bold magenta")
        hdr.append("   total: ")
        hdr.append(fmt(sess_total), style="bold cyan")
        num_panes = sum(len(w["panes"]) for w in wins.values())
        hdr.append(f"  ({len(wins)} windows, {num_panes} panes)", style="dim")

        t = Table(box=box.SIMPLE_HEAD, show_header=True,
                  header_style="bold", padding=(0, 1))
        t.add_column("#",       max_width=3,  justify="right")
        t.add_column("Window",  max_width=10, no_wrap=True)
        t.add_column("P",       max_width=3,  justify="center")
        t.add_column("Shell",   max_width=8,  no_wrap=True)
        t.add_column("RAM",     max_width=9,  justify="right")
        t.add_column("Top process (RAM)", min_width=20, no_wrap=True)

        def top_label(proc: dict, indent: str = "") -> str:
            name = short_cmdline(proc["cmdline"], proc["name"], 16)
            return f"{indent}[cyan]{name}[/cyan] [dim]{fmt(proc['memory'])}[/dim]"

        for (win_idx, win_name), win in sorted(wins.items()):
            for pane in win["panes"]:
                c   = acol(pane["memory"], total_ram)
                dot = "[green]●[/green]" if pane["active"] else "[dim]○[/dim]"
                top = pane["top"]

                t.add_row(
                    f"[bold]{win_idx}[/bold]",
                    win_name[:10],
                    f"{dot}{pane['pane_idx']}",
                    f"[bold]{pane['cmd'][:8]}[/bold]",
                    f"[{c}]{fmt(pane['memory'])}[/{c}]",
                    top_label(top[0]) if top else "",
                )
                for sub in top[1:3]:
                    if sub["memory"] < 10 << 20:
                        continue
                    t.add_row("", "", "", "", "", top_label(sub, "  ↳ "))

        pieces += [hdr, t]

    return Panel(Group(*pieces),
                 title="[bold green]  tmux [/bold green]",
                 box=box.ROUNDED, padding=(0, 1))


# ──────────────────────────── sections ─────────────────────────────────────

def apps_section(tree: PTree, total_ram: int, top_n: int = 20) -> Panel:
    groups = tree.app_totals()
    t = Table(box=box.SIMPLE_HEAD, show_header=True,
              header_style="bold magenta", padding=(0, 1))
    t.add_column("App",   min_width=20, max_width=26, no_wrap=True)
    t.add_column("N",     justify="right", max_width=4, no_wrap=True, style="dim")
    t.add_column("RAM",   justify="right", min_width=8, max_width=9, no_wrap=True)
    t.add_column("Usage", min_width=22, no_wrap=True)

    for g in groups[:top_n]:
        c = acol(g["total"], total_ram)
        t.add_row(
            f"[{c}]{g['name']}[/{c}]",
            str(g["count"]),
            f"[{c}]{fmt(g['total'])}[/{c}]",
            bar_str(g["total"], total_ram, 14),
        )
    return Panel(t, title="[bold] All Apps [/bold]", box=box.ROUNDED, padding=(0, 1))

def sys_header(mem) -> Panel:
    used = mem.total - mem.available
    t = Text()
    t.append("  RAM  ", style="bold white on blue")
    t.append("  Used: ")
    t.append(fmt(used), style="bold cyan")
    t.append("  /  ")
    t.append(fmt(mem.total), style="bold white")
    t.append("    ")
    t.append_text(bar_text(used, mem.total, 28))
    t.append("    Available: ")
    t.append(fmt(mem.available), style="bold green")
    swap = psutil.swap_memory()
    if swap.total:
        t.append("    Swap: ")
        t.append(fmt(swap.used), style="yellow" if swap.percent > 20 else "dim")
        t.append(f"/{fmt(swap.total)}", style="dim")
    return Panel(t, box=box.SIMPLE_HEAD, padding=(0, 1))


# ──────────────────────────── textual TUI ──────────────────────────────────

def build_tui(interval: float, top_n: int):
    from textual.app import App, ComposeResult
    from textual.widgets import Static, Footer
    from textual.containers import VerticalScroll

    SPINNER = ["⠋", "⠙", "⠹", "⠸", "⠼", "⠴", "⠦", "⠧", "⠇", "⠏"]

    class MemTopApp(App):
        CSS = """
        VerticalScroll { height: 1fr; }
        Static { width: 100%; }
        #header { height: auto; }
        """
        BINDINGS = [
            ("q", "quit", "Quit"),
            ("r", "force_refresh", "Refresh now"),
        ]

        def __init__(self, interval: float, top_n: int):
            super().__init__()
            self.interval  = interval
            self.top_n     = top_n
            self.ptree     = PTree()
            self.count     = 0
            self._spin_idx = 0

        def compose(self) -> ComposeResult:
            with VerticalScroll():
                yield Static(id="header")
                yield Static(id="apps")
                yield Static(id="chrome")
                yield Static(id="tmux")
            yield Footer()

        def on_mount(self) -> None:
            self._do_refresh()
            self.set_interval(self.interval, self._do_refresh)

        def _do_refresh(self) -> None:
            self.ptree.scan()
            self.count += 1
            self._spin_idx = (self._spin_idx + 1) % len(SPINNER)
            spin = SPINNER[self._spin_idx]
            ts   = time.strftime("%H:%M:%S")

            mem = psutil.virtual_memory()
            total_ram = mem.total

            hdr = Panel(
                sys_header(mem).renderable,
                title=f"[dim]{spin} refresh #{self.count}  {ts}  —  "
                      f"q quit  r refresh now  ↑↓ scroll[/dim]",
                box=box.SIMPLE_HEAD, padding=(0, 1),
            )
            self.query_one("#header", Static).update(hdr)
            self.query_one("#apps",   Static).update(
                apps_section(self.ptree, total_ram, self.top_n))

            chrome = chrome_section(self.ptree, total_ram)
            self.query_one("#chrome", Static).update(chrome or "")

            tmux = tmux_section(self.ptree, total_ram)
            self.query_one("#tmux",   Static).update(tmux or "")

        def action_force_refresh(self) -> None:
            self._do_refresh()

    return MemTopApp(interval, top_n)


# ──────────────────────────── --once mode ──────────────────────────────────

def print_once(top_n: int):
    console = Console()
    tree = PTree()
    mem = psutil.virtual_memory()
    total_ram = mem.total

    parts: list = [sys_header(mem), apps_section(tree, total_ram, top_n)]
    chrome = chrome_section(tree, total_ram)
    if chrome:
        parts.append(chrome)
    tmux = tmux_section(tree, total_ram)
    if tmux:
        parts.append(tmux)
    parts.append(Align.center(f"[dim] memtop snapshot · {time.strftime('%H:%M:%S')} [/dim]"))
    console.print(Group(*parts))


# ──────────────────────────── main ─────────────────────────────────────────

def main():
    import argparse
    ap = argparse.ArgumentParser(description="memtop — hierarchical RAM monitor")
    ap.add_argument("--once", "-1", action="store_true", help="Print once and exit")
    ap.add_argument("--interval", "-i", type=float, default=3.0,
                    help="Refresh interval in seconds (default: 3)")
    ap.add_argument("--top", type=int, default=20,
                    help="Top N apps to show (default: 20)")
    args = ap.parse_args()

    if args.once:
        print_once(args.top)
    else:
        app = build_tui(args.interval, args.top)
        app.run()


if __name__ == "__main__":
    main()
