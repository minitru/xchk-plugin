#!/usr/bin/env python3
"""xChk session bridge: the background waiter (30 Nov 2026).

Sean, of the Stop hook's long-poll: "it should poll all the time, costs nothing, and if I want it to stop, i turn the
agent off on the machine".

One concern: while a Claude Code session sits idle, wait on the plate's inbox, and when a person's message arrives wake
the session with it. Nothing else: the Stop hook (xchk_hook.on_stop_inbox) still reports the turn, flushes the chain and
takes a message that is already waiting.

How it runs. hooks.json registers this file on Stop with "asyncRewake": true. Claude Code starts it in the background
at each Stop without holding the turn, enforces no timeout on it, and when it exits 2 wakes the session, idle or not,
with what it wrote to stderr (code.claude.com/docs/en/hooks; seen on 2.1.332 in a terminal on 30 Nov 2026: a session
idle for ten seconds answered a waiter's line). So the wait costs no model call and holds no terminal, which the Stop
hook's own wait could not do: a hook that waits is a hook that blocks, and it could only outlast its timeout by waking
the model every window.

The rules, and why:
  1. ONE WAITER PER SESSION. Every Stop starts this file again. A pid file per session under ~/.xchk/inbox-wait says
     who is waiting; a second start that finds a live waiter exits 0 at once.
  2. THE CEREMONY FIRST, as the Stop rail's rule 3: a message is acknowledged to the registry (which writes the
     delivery on the plate's ledger) BEFORE its words are written for the model. An ack that fails wakes nobody: the
     thread shows the message delivered but not read, and the person sends it again. Unrecorded is undelivered.
  3. SILENCE IS THE SAFE STATE, as the Stop rail's rule 5. An unreachable registry, an answer this cannot read, a
     failed ack: no wake. It waits and asks again, and after WAIT_ERRORS_MAX failures in a row it stops (exit 0); the
     next Stop starts a new waiter. It never exits 2 without an acknowledged message from the registry in hand.
  4. A REGISTRY THAT DOES NOT HOLD ENDS IT. The poll says mode=wait and the registry answers `listening: true` when it
     holds such a poll. An older registry answers at once without it; asking again would be a tight loop, so this stops.
  5. IT DIES WITH ITS SESSION. Each round it checks that its parent is still the process that started it; a waiter
     whose harness is gone exits. WAIT_LIFE_SEC is the last net.
  5a. A ONE-SHOT RUN HAS NO WAITER (3 Dec 2026). `claude -p` answers once and exits; nobody can continue it. This file
     said the harness kills a background hook at teardown. Claude Code 2.1.333 does not: it holds the run's result and
     its exit until the waiter ends, so every headless run on a machine that keeps listening never returned (seen with
     a one-word prompt, and with a run started over A2A whose caller got no reply). So when the parent's command line
     says print mode (-p / --print) without a streaming input (--input-format stream-json, which the desktop app and
     the SDK use for a session that goes on), this exits 0 before it claims anything. A command line it cannot read
     is treated as a session that goes on: the waiter runs, as before. The words of a prompt are in that command
     line too; one that holds a bare -p reads as one-shot and that session gets no waiter, which is rule 3's silence.
  6. Claude Code only, off where the rail is off: the same switch as the Stop rail, inbox_poll_sec in
     ~/.xchk/claude.json (0 = off on this machine), read through the gate's own config, never the environment.
  7. A wake is not an approval. The words reach the model as the next thing said; every tool call it then makes goes
     through the gate like any other.

Exit codes: 2 = a recorded message is on stderr, wake the session. 0 = everything else. Nothing on stdout, ever.
"""
from __future__ import annotations

import hashlib
import json
import os
import sys
import time
from pathlib import Path
from urllib.parse import quote

PLUGIN_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(PLUGIN_ROOT))
sys.path.insert(0, str(PLUGIN_ROOT / "hooks"))

MAX_STDIN_BYTES = 512 * 1024
WAIT_DIR = Path("~/.xchk/inbox-wait").expanduser()
WAIT_ERRORS_MAX = 20            # failures in a row before the waiter gives up until the next Stop
WAIT_BACKOFF_SEC = 30           # between two failed rounds
WAIT_LIFE_SEC = 7 * 24 * 3600   # rule 5's last net: no waiter outlives a week
WAKE = 2


def lock_path(session_id: str) -> Path:
    return WAIT_DIR / (hashlib.sha256(str(session_id).encode("utf-8", "replace")).hexdigest()[:32] + ".pid")


def alive(pid: int) -> bool:
    try:
        os.kill(pid, 0)
    except ProcessLookupError:
        return False
    except PermissionError:
        return True
    except (OSError, ValueError, OverflowError):
        return False
    return True


def claim(path: Path, pid: int) -> bool:
    """rule 1: True when this process is now the session's one waiter. A pid file left by a dead waiter is replaced."""
    try:
        path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    except OSError:
        return False
    for _ in range(2):
        try:
            fd = os.open(str(path), os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        except FileExistsError:
            try:
                other = int(path.read_text().strip() or "0")
            except (OSError, ValueError):
                other = 0
            if other > 0 and other != pid and alive(other):
                return False
            try:
                path.unlink()
            except OSError:
                return False
            continue
        except OSError:
            return False
        with os.fdopen(fd, "w") as f:
            f.write(str(pid))
        return True
    return False


def holds(path: Path, pid: int) -> bool:
    try:
        return path.read_text().strip() == str(pid)
    except OSError:
        return False


def release(path: Path, pid: int) -> None:
    if holds(path, pid):
        try:
            path.unlink()
        except OSError:
            pass


def one_shot(args: str) -> bool:
    """rule 5a: True when a harness's command line says it answers once and exits. Pure, so the tests drive it."""
    toks = str(args or "").split()
    if not any(t in ("-p", "--print") for t in toks[1:]):
        return False
    for i, t in enumerate(toks):
        if t == "--input-format=stream-json" or (t == "--input-format" and toks[i + 1:i + 2] == ["stream-json"]):
            return False
    return True


def parent_args(pid: int) -> str:
    """The parent's command line, or "" when it cannot be read (rule 5a: then the waiter runs)."""
    try:
        import subprocess
        return subprocess.run(["/bin/ps", "-o", "args=", "-p", str(int(pid))], capture_output=True, text=True, timeout=5).stdout.strip()
    except Exception:                                     # noqa: BLE001
        return ""


def wait_for_message(gate, client, cfg: dict, run: dict, sid: str, wait: int, *, parent: int, lock: Path, pid: int,
                     sleep=time.sleep, clock=time.time, getppid=os.getppid) -> str | None:
    """The words to wake the session with, or None when the waiter should end quietly. Pure of process exit, so it is
    what the tests drive."""
    errors = 0
    started = clock()
    margin = getattr(gate, "INBOX_POLL_MARGIN_SEC", 15)
    while True:
        if getppid() != parent or not holds(lock, pid) or clock() - started > WAIT_LIFE_SEC:
            return None                                   # rule 5, rule 1
        failed = False
        msg = None
        try:
            status, body = client.request("GET", f"/api/agents/session-bridge/poll?wait={wait}&session={quote(sid)}&mode=wait",
                                          timeout=wait + margin)
            if status != 200 or not isinstance(body, dict):
                failed = True
            elif body.get("listening") is not True:
                return None                               # rule 4
            else:
                msg = body.get("message")
        except Exception:                                 # noqa: BLE001 — rule 3
            failed = True
        if not failed and isinstance(msg, dict) and msg.get("id") and isinstance(msg.get("text"), str) and msg["text"].strip():
            try:                                          # rule 2: the ceremony first
                st, _ack = client.request("POST", "/api/agents/session-bridge/ack",
                                          {"messageId": str(msg["id"]), "sessionId": sid}, timeout=15)
            except Exception:                             # noqa: BLE001
                st = 0
            if st == 200:
                who = str(msg.get("byEmail") or "the plate's thread")
                notes = ""
                try:
                    notes = gate.inbox_file_notes(msg["text"], cfg)   # the Stop rail's rule 9: after the ack, never before
                except Exception:                         # noqa: BLE001 — rule 12 there: a failed fetch is not a failed delivery
                    notes = ""
                limit = getattr(gate, "STOP_REASON_CHARS", 8000)
                return (f"xchk: a message from {who} via the thread of plate {run.get('plate')} "
                        f"(the person continuing this session from the phone or the wall): {msg['text'].strip()}" + notes)[:limit]
            failed = True                                 # unrecorded is undelivered: no wake
        if failed:
            errors += 1
            if errors >= WAIT_ERRORS_MAX:
                return None
            sleep(WAIT_BACKOFF_SEC)
        else:
            errors = 0


def main() -> int:
    try:
        raw = sys.stdin.read(MAX_STDIN_BYTES)
        data = json.loads(raw) if raw.strip() else {}
    except Exception:                                     # noqa: BLE001
        return 0
    if not isinstance(data, dict):
        return 0
    sid = str(data.get("session_id") or "")
    if not sid:
        return 0
    if one_shot(parent_args(os.getppid())):
        return 0                                          # rule 5a
    try:
        import xchk_hook as gate   # the gate's own config, harness, client and run ticket
        step_aside = getattr(gate, "plugin_head_should_step_aside", None)
        if step_aside and step_aside(__file__, gate.resolve_harness(data)):
            return 0                                      # one gate per event: the standalone copy waits
        gate.apply_harness(gate.resolve_harness(data), sid)
        if gate.HARNESS != "claude":
            return 0                                      # rule 6
        cfg = gate.load_config() or {}
        wait = gate.inbox_poll_sec(cfg)
        client = gate.make_client(cfg)
        run = gate.load_run(sid)
    except Exception:                                     # noqa: BLE001 — rule 3
        return 0
    if wait <= 0 or not getattr(client, "configured", False) or not run or not run.get("plate"):
        return 0
    pid = os.getpid()
    lock = lock_path(sid)
    if not claim(lock, pid):
        return 0
    try:
        words = wait_for_message(gate, client, cfg, run, sid, wait, parent=os.getppid(), lock=lock, pid=pid)
    except Exception:                                     # noqa: BLE001 — rule 3
        words = None
    release(lock, pid)
    if not words:
        return 0
    sys.stderr.write(words + "\n")
    sys.stderr.flush()
    return WAKE


if __name__ == "__main__":
    try:
        code = main()
    except BaseException:                                 # noqa: BLE001 — never a traceback at the harness; never a wake on a guess
        code = 0
    sys.exit(code)
