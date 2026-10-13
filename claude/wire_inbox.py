#!/usr/bin/env python3
"""Wire gelen kutusu kancası (UserPromptSubmit + PostToolUse).

Kanalsız açılmış Claude oturumlarında (`--dangerously-load-development-channels server:wire` yok)
wire-mcp gelen mesajı ~/.wire/inbox/<claude-pid>.jsonl dosyasına yazar. Bu kanca o dosyayı okuyup
mesajları oturumun bağlamına ekler ve dosyayı boşaltır. Kanallı oturumda dosya hiç oluşmaz.
"""
import json
import os
import subprocess
import sys

INBOX_DIR = os.path.expanduser("~/.wire/inbox")


def claude_pid():
    pid = os.getppid()
    for _ in range(8):
        try:
            out = subprocess.run(["ps", "-o", "ppid=,command=", "-p", str(pid)],
                                 capture_output=True, text=True, timeout=3).stdout.strip()
        except Exception:
            return None
        if not out:
            return None
        ppid, _, cmd = out.partition(" ")
        exe = cmd.split()[0] if cmd else ""
        if os.path.basename(exe) == "claude" or "/claude/versions/" in exe:
            return pid
        pid = int(ppid)
        if pid <= 1:
            return None
    return None


def esc(v):
    return str(v).replace('"', "'")


def main():
    try:
        event = json.load(sys.stdin).get("hook_event_name", "UserPromptSubmit")
    except Exception:
        event = "UserPromptSubmit"
    pid = claude_pid()
    if not pid:
        return
    path = os.path.join(INBOX_DIR, f"{pid}.jsonl")
    if not os.path.exists(path):
        return
    taking = path + ".taking"
    try:
        os.rename(path, taking)
    except OSError:
        return
    with open(taking) as f:
        lines = f.read().splitlines()
    os.unlink(taking)
    blocks = []
    for line in lines:
        try:
            m = json.loads(line)
        except ValueError:
            continue
        attrs = f'sender="{esc(m.get("from_name") or m.get("from"))}" kind="{esc(m.get("type"))}" msg_id="{esc(m.get("id"))}"'
        for k in ("reply_to", "status"):
            if m.get(k):
                attrs += f' {k}="{esc(m[k])}"'
        blocks.append(f"<wire-message {attrs}>\n{m.get('text', '')}\n</wire-message>")
    if not blocks:
        return
    text = ("Wire üzerinden gelen mesaj(lar). Cevap transcript'e yazılınca karşıya gitmez; "
            "wire_send ile to=sender, msg_type=reply, reply_to=msg_id gönder.\n" + "\n".join(blocks))
    print(json.dumps({"hookSpecificOutput": {"hookEventName": event, "additionalContext": text}}))


if __name__ == "__main__":
    main()
