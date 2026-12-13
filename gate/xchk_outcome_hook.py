#!/usr/bin/env python3
"""xChk outcome hook (PostToolUse, PostToolUseFailure) — "allowed" is not "done". 2 Oct 2026.

The gate records that an action was AUTHORIZED. This hook, run by the harness after the tool has returned, tells
the registry how it ENDED: completed or failed, with a digest of the result the harness saw and the time. The
registry appends that as its own record linked to the decision (never an edit of it), and reconciliation counts the
decisions that ran and were never reported on — the "owned unknown" of an agent killed after dispatch.

Self-reported by the host, like the recorder: evidence for recovery and reconciliation, not proof of effect at
the target. Never blocks, never speaks: no output, exit 0 on every path. A failure here must not touch the session.
The tool's output itself never leaves the host — only its hash.

5 Oct 2026: when the tool wrote a file, the report also carries the sha256 of that file as it stands after the
write (`artifactHash`). Sealed with the outcome record, it lets anyone holding the file check it against the run
that wrote it. The file never leaves the host either.
"""
from __future__ import annotations

import hashlib
import json
import os
import sys
import time
from pathlib import Path

PLUGIN_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(PLUGIN_ROOT))
sys.path.insert(0, str(PLUGIN_ROOT / "hooks"))

MAX_STDIN_BYTES = 4 * 1024 * 1024   # tool results can be large; the hash is taken over what the harness sent

# 13 Oct 2026: Claude Code tells a hook about a tool that FAILED on its own event, PostToolUseFailure, not on
# PostToolUse. This hook was registered for PostToolUse alone and refused any other event, so a failed tool was never
# reported and its decision read "outcome unknown" for good. Seen on ENG-WNP3: 47 tool calls that returned an error
# across about 1,700, 47 decisions with no ending, and not one outcome record marked failed for any tool.
ENDED_EVENTS = ("posttooluse", "posttoolusefailure")


def _status(resp) -> str:
    """completed | failed, from what the harness reports about the tool call. Conservative: only an explicit
    failure signal counts as failed."""
    if isinstance(resp, dict):
        for k in ("is_error", "isError", "error", "interrupted", "timed_out", "timedOut"):
            if resp.get(k):
                return "failed"
        code = resp.get("exit_code", resp.get("exitCode"))
        if isinstance(code, int) and code != 0:
            return "failed"
    return "completed"


MAX_ARTIFACT_BYTES = 256 * 1024 * 1024   # a file larger than this is not hashed: this hook must stay quick
FILE_WRITE_WIRES = ("write_file", "patch")


def _artifact_hash(tool_input: dict):
    """sha256 of the file a write tool just left on disk, or None. None means "not reported", never a guess: a
    missing path, a file that is not a regular file, one too large, or one that cannot be read."""
    path = tool_input.get("file_path") or tool_input.get("notebook_path")
    if not path or not isinstance(path, str):
        return None
    try:
        p = Path(path)
        if not p.is_file() or p.stat().st_size > MAX_ARTIFACT_BYTES:
            return None
        digest = hashlib.sha256()
        with p.open("rb") as f:
            for chunk in iter(lambda: f.read(1024 * 1024), b""):
                digest.update(chunk)
        return digest.hexdigest()
    except Exception:
        return None


# A STEP THAT WAS ALLOWED AND THEN DID NOT RUN (10 Dec 2026; Sean, of ENG-WNP3 purple again: "again", then "Yes, write the
# patch"). The gate allows a call at PreToolUse; the harness can still stop it before it starts: the person says no at
# its permission prompt, or its own safety check refuses. No tool ran, so PostToolUse and PostToolUseFailure never fire,
# nothing reports an end, and fifteen minutes later the plate reads "ran and never said how it ended" until a person
# records a finding by hand (six times on ENG-WNP3, 6-10 Dec). Claude Code tells no hook about a refusal at the prompt,
# so the gate reads what the harness itself wrote: at the allow it leaves a note under the call's tool_use_id, and after
# a later tool, or at Stop, it looks in the session's transcript for that call's result. A result that is the harness's
# own refusal is reported as failed, by the decision's reference, with a hash that says it did not run. A result of any
# other kind means the call ran, and the events above report it. No result yet means it may still be running: the note
# waits. Only a harness that sends tool_use_id and transcript_path leaves a note; the others are as they were.
# Bookkeeping throughout: nothing here can change a decision, and every failure is silence.
NOT_RUN_SIGNS = (
    "The user doesn't want to proceed with this tool use",            # refused at the permission prompt
    "Permission for this command was denied by a built-in",           # the harness's own safety check
)
PENDING_TTL_SEC = 24 * 60 * 60            # a note this old is dropped unreported: the decision stays unknown, as before
# EVERY ENDING IS REPORTED (13 Dec 2026; Sean, of four steps on ENG-WNP3 that "never said how they ended": a hold the gate
# gave up waiting on, two calls during the registry's outage on 13 Dec, and a call he stopped). Three gaps closed here:
#  - a report the registry did not take (no answer, or a 5xx) was dropped as if delivered: it now waits in an outbox and
#    is sent at the next sweep, oldest first;
#  - a call the person stopped before it finished left no PostToolUse and no sign the sweep knew: it is now reported as
#    failed, its hash saying it was interrupted (it may have done part of its work, so it is not "not run");
#  - a call refused because the registry did not answer has no reference to report against: it is reported by tool and
#    summary, as the outcome route has always allowed, and the registry matches it to a decision it made in the last hour.
INTERRUPT_SIGNS = (
    "[Request interrupted by user",                                   # Claude Code, the person pressed stop
    "[Stopped by the user",                                            # the desktop app's wording of the same
)
OUTBOX_TTL_SEC = 24 * 60 * 60             # a report kept longer than this is dropped: the decision stays unknown
OUTBOX_NOREF_TTL_SEC = 50 * 60            # the registry matches a report without a reference only within an hour
PENDING_SETTLE_SEC = 2                    # the transcript is written a moment after the hook returns
TRANSCRIPT_TAIL_BYTES = 4 * 1024 * 1024   # the refusal is recent; a long session's transcript is not read whole


def _safe_id(value) -> str:
    return "".join(c for c in str(value or "") if c.isalnum() or c in "-_")[:96]


def _session_of(data: dict) -> str:
    return str(data.get("session_id") or data.get("conversation_id") or data.get("conversationId") or "")


def pending_mark(state_dir, data: dict, auth_ref, tool: str, summary: str, now=None) -> None:
    """Leave the note for a call the licence just allowed. Never raises."""
    try:
        sid, tid = _safe_id(_session_of(data)), _safe_id(data.get("tool_use_id"))
        transcript = data.get("transcript_path")
        if not sid or not tid or not auth_ref or not isinstance(transcript, str) or not transcript.endswith(".jsonl"):
            return
        d = Path(state_dir) / "pending"
        d.mkdir(parents=True, exist_ok=True)
        os.chmod(d, 0o700)
        fd = os.open(d / f"{sid}.{tid}.json", os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, "w") as f:
            json.dump({"authRef": str(auth_ref), "tool": str(tool), "summary": str(summary)[:400], "toolUseId": str(data.get("tool_use_id")),
                       "transcript": transcript, "at": time.time() if now is None else now}, f)
    except Exception:
        pass


def pending_clear(state_dir, data: dict) -> None:
    """The call ran and its end is being reported: its note goes. Never raises."""
    try:
        sid, tid = _safe_id(_session_of(data)), _safe_id(data.get("tool_use_id"))
        if sid and tid:
            (Path(state_dir) / "pending" / f"{sid}.{tid}.json").unlink()
    except Exception:
        pass


def _results_in_tail(transcript: str, wanted: set) -> dict:
    """tool_use_id -> (is_error, text) for the wanted calls whose result is in the transcript's tail."""
    found: dict = {}
    try:
        p = Path(transcript)
        if not p.is_file():
            return found
        with p.open("rb") as f:
            size = p.stat().st_size
            f.seek(max(0, size - TRANSCRIPT_TAIL_BYTES))
            tail = f.read().decode("utf-8", "replace")
    except Exception:
        return found
    for line in tail.splitlines():
        if '"tool_result"' not in line:
            continue
        try:
            content = (json.loads(line).get("message") or {}).get("content")
        except Exception:
            continue   # the tail's first line is usually cut
        for block in content if isinstance(content, list) else []:
            if not isinstance(block, dict) or block.get("type") != "tool_result" or block.get("tool_use_id") not in wanted:
                continue
            c = block.get("content")
            text = c if isinstance(c, str) else " ".join(str(x.get("text") or "") for x in c if isinstance(x, dict)) if isinstance(c, list) else ""
            found[block.get("tool_use_id")] = (bool(block.get("is_error")), text)
    return found


def _not_run_body(auth_ref, tool, summary, sign, t) -> dict:
    """The outcome report for a decision that ran nothing. The hash says what kind of ending it was."""
    return {
        "authRef": auth_ref, "tool": tool, "summary": summary, "status": "failed",
        "resultHash": hashlib.sha256(json.dumps({"not_run": sign}, sort_keys=True).encode("utf-8")).hexdigest(),
        "endedAt": time.strftime("%Y-%m-%dT%H:%M:%S", time.gmtime(t)) + "Z",
    }


def _delivered(resp) -> bool:
    """The registry took the report, or refused it for good (a 4xx other than 429). No answer (-1), a 5xx or a 429 is
    not delivered. None is what an older client returned on success."""
    if resp is None:
        return True
    try:
        code = int(resp[0])
    except Exception:
        return False
    return 200 <= code < 500 and code != 429


def _outbox_put(state_dir, body, now=None) -> None:
    try:
        d = Path(state_dir) / "outbox"
        d.mkdir(parents=True, exist_ok=True)
        t = time.time() if now is None else now
        key = hashlib.sha256(json.dumps(body, sort_keys=True).encode("utf-8")).hexdigest()[:16]
        fd = os.open(d / f"{int(t):012d}.{key}.json", os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, "w") as f:
            json.dump({"at": t, "body": body}, f)
    except Exception:
        pass


def post_outcome(client, body, state_dir=None, now=None) -> bool:
    """Send one outcome. One the registry did not take waits in the outbox for the next sweep (13 Dec 2026). Never raises."""
    try:
        resp = client.request("POST", "/api/agents/outcome", body=body, timeout=5)
    except Exception:
        resp = (-1, None)
    if _delivered(resp):
        return True
    if state_dir is not None:
        _outbox_put(state_dir, body, now)
    return False


def flush_outbox(state_dir, client, now=None) -> int:
    """Send what the outbox holds, oldest first; stop at the first the registry still does not take. Never raises."""
    sent = 0
    try:
        d = Path(state_dir) / "outbox"
        if not d.is_dir():
            return 0
        t = time.time() if now is None else now
        for p in sorted(d.glob("*.json")):
            try:
                item = json.loads(p.read_text())
                body, age = item["body"], t - float(item.get("at") or 0)
            except Exception:
                p.unlink()
                continue
            if age > (OUTBOX_TTL_SEC if body.get("authRef") else OUTBOX_NOREF_TTL_SEC):
                p.unlink()
                continue
            try:
                resp = client.request("POST", "/api/agents/outcome", body=body, timeout=5)
            except Exception:
                resp = (-1, None)
            if not _delivered(resp):
                break                              # the registry is still away: the rest wait, in order
            p.unlink()
            sent += 1
    except Exception:
        pass
    return sent


def report_not_run(client, auth_ref, tool, summary, why, now=None, state_dir=None) -> bool:
    """Report at once that a decision ran nothing (11 Dec 2026: an approved call the gate then refused; 13 Dec: a hold
    the gate stopped waiting on). Kept in the outbox when the registry does not take it. Never raises."""
    try:
        if not auth_ref:
            return False
        return post_outcome(client, _not_run_body(auth_ref, tool, str(summary or "")[:400], why, time.time() if now is None else now), state_dir, now)
    except Exception:
        return False


def report_unanswered(client, tool, summary, run_seq, why, now=None, state_dir=None) -> bool:
    """A call refused because the registry did not answer (13 Dec 2026). The gate holds no reference, so the report names
    the tool and summary, and the run; the registry matches it to the newest decision of theirs in the last hour that has
    no ending, if it made one. It is sent when the registry is back. Never raises."""
    try:
        t = time.time() if now is None else now
        body = _not_run_body(None, tool, str(summary or "")[:400], why, t)
        body.pop("authRef", None)
        if run_seq is not None:
            body["runSeq"] = run_seq
        return post_outcome(client, body, state_dir, now)
    except Exception:
        return False


def not_run_sweep(state_dir, session_id: str, client, now=None) -> int:
    """Report the session's allowed calls that the harness then refused. Returns how many were reported. Never raises."""
    reported = 0
    try:
        flush_outbox(state_dir, client, now)      # what the registry did not take before goes first (13 Dec 2026)
        sid = _safe_id(session_id)
        d = Path(state_dir) / "pending"
        if not sid or not d.is_dir():
            return 0
        t = time.time() if now is None else now
        notes = []
        for f in d.glob(f"{sid}.*.json"):
            try:
                note = json.loads(f.read_text())
                age = t - float(note.get("at") or 0)
            except Exception:
                continue
            if age > PENDING_TTL_SEC:
                f.unlink()
            elif age >= PENDING_SETTLE_SEC and note.get("toolUseId") and note.get("authRef"):
                notes.append((f, note))
        by_transcript: dict = {}
        for f, note in notes:
            by_transcript.setdefault(str(note.get("transcript") or ""), []).append((f, note))
        for transcript, group in by_transcript.items():
            results = _results_in_tail(transcript, {n["toolUseId"] for _, n in group})
            for f, note in group:
                got = results.get(note["toolUseId"])
                if got is None:
                    continue                       # no result yet: it may still be running
                is_error, text = got
                sign = next((s for s in NOT_RUN_SIGNS if is_error and text.lstrip().startswith(s)), None)
                stopped = next((s for s in INTERRUPT_SIGNS if text.lstrip().startswith(s)), None)
                if sign is None and stopped is None:
                    f.unlink()                     # it ran: PostToolUse or PostToolUseFailure reports it
                    continue
                body = _not_run_body(note["authRef"], note.get("tool"), note.get("summary"), sign, t)   # the harness refused the call and nothing ran
                if sign is None:                   # stopped by the person: it may have done part of its work, so it is not "not run"
                    body["resultHash"] = hashlib.sha256(json.dumps({"interrupted": stopped}, sort_keys=True).encode("utf-8")).hexdigest()
                try:
                    resp = client.request("POST", "/api/agents/outcome", body=body, timeout=5)
                except Exception:
                    resp = (-1, None)
                if not _delivered(resp):
                    continue                       # the registry did not take it: the note waits for the next sweep
                f.unlink()
                reported += 1
    except Exception:
        pass
    return reported


def main() -> None:
    try:
        raw = sys.stdin.buffer.read(MAX_STDIN_BYTES)
        data = json.loads(raw.decode("utf-8", "replace") or "{}")
    except Exception:
        return
    if not isinstance(data, dict):
        return
    event = str(data.get("hook_event_name") or "").lower()
    if event not in ENDED_EVENTS:
        return
    tool_failed = event == "posttoolusefailure"
    tool_name = str(data.get("tool_name") or "")
    tool_input = data.get("tool_input") if isinstance(data.get("tool_input"), dict) else {}
    if not tool_name:
        return
    try:
        import xchk_hook as gate   # the gate's own config, harness, run state and summary — one home
        # One gate per event (20 Nov 2026): a plugin-store copy steps aside when a standalone copy is registered; the
        # getattr keeps this hook working beside a gate that predates the function. See plugin_head_should_step_aside.
        step_aside = getattr(gate, "plugin_head_should_step_aside", None)
        if step_aside and step_aside(__file__, gate.resolve_harness(data)):
            return
        session_id = str(data.get("session_id") or data.get("conversation_id") or data.get("conversationId") or "")
        gate.apply_harness(gate.resolve_harness(data), session_id)
        # Grok (30 Nov 2026): the outcome is filed under the name the decision was filed under, so the gate's own
        # translation is asked. getattr: beside a gate that predates it, as it was.
        grok_normalize = getattr(gate, "grok_normalize", None)
        if grok_normalize and gate.HARNESS == "grok":
            data = grok_normalize(data)
            tool_name = str(data.get("tool_name") or tool_name)
            tool_input = data.get("tool_input") if isinstance(data.get("tool_input"), dict) else tool_input
        cfg = gate.load_config()
        client = gate.make_client(cfg)
        if not getattr(client, "configured", False):
            return
        # One answer per Grok event (30 Nov 2026): the outcome is filed by the first of Grok's two registrations to
        # run; the second finds the first's sealed note and files nothing. getattr: beside a gate that predates it.
        answered = getattr(gate, "grok_answered", None)
        if answered and answered(raw, cfg) is not None:
            return
        mapped = gate.TOOL_MAP.get(tool_name)
        if not mapped:
            if tool_name in gate.UNGATED_TOOLS:
                return   # never gated, so there is no decision to report on
            mapped = gate.CATCHALL_WIRE
        # The same summary the gate sent when it asked: that is how the registry finds the decision.
        summary = gate.summarize(tool_name, tool_input) or f"{gate.HARNESS_LABEL} {tool_name}"
        # a failed tool has no response; what the harness says of the failure is what is hashed
        resp = {"error": data.get("error"), "is_interrupt": data.get("is_interrupt")} if tool_failed else data.get("tool_response")
        result_hash = hashlib.sha256(json.dumps(resp, sort_keys=True, default=str, ensure_ascii=False).encode("utf-8")).hexdigest()
        body = {
            "tool": mapped,
            "summary": summary[:400],
            "status": "failed" if tool_failed else _status(resp),
            "resultHash": result_hash,
            "endedAt": time.strftime("%Y-%m-%dT%H:%M:%S", time.gmtime()) + "Z",
        }
        if mapped in FILE_WRITE_WIRES and body["status"] == "completed":
            artifact = _artifact_hash(tool_input)
            if artifact:
                body["artifactHash"] = artifact
        run = gate.load_run(session_id)
        if run and run.get("runSeq") is not None:
            body["runSeq"] = run["runSeq"]
        post_outcome(client, body, gate.STATE_DIR)             # kept in the outbox when the registry does not take it (13 Dec 2026)
        pending_clear(gate.STATE_DIR, data)                    # this call ran: its note goes (10 Dec 2026)
        not_run_sweep(gate.STATE_DIR, session_id, client)      # and any earlier call the harness refused is reported
        if answered:
            gate.grok_answer_mark(raw, cfg, "")
        # 17 Oct 2026: the answer stays on the host, for the act-against-content reading made at the next act
        # (xchk_act_reading.py). Cut at 6,000 characters, the paper's limit; past it the content is not read.
        try:
            import xchk_act_reading
            text = xchk_act_reading.answer_text(resp) if not tool_failed else ""
            keep = {"tool": mapped, "text": text[:xchk_act_reading.CONTENT_CHARS],
                    "cut": len(text) > xchk_act_reading.CONTENT_CHARS, "chars": len(text),
                    "hash": hashlib.sha256(text.encode("utf-8")).hexdigest(), "at": time.time()}
            sp = gate.state_path(session_id)
            p = sp.with_name(sp.stem + ".last-answer.json")
            gate.STATE_DIR.mkdir(parents=True, exist_ok=True)
            fd = os.open(p, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
            with os.fdopen(fd, "w") as f:
                json.dump(keep, f)
        except Exception:
            pass
    except Exception:
        return


if __name__ == "__main__":
    try:
        main()
    finally:
        if os.environ.get("XCHK_HARNESS") == "cursor":
            print(json.dumps({"continue": True}))
    sys.exit(0)
