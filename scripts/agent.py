#!/usr/bin/env python3
"""Agent LLM w roli atakujacego (ograniczony zakres). Jedno polecenie na ture, tylko powloka honeypota (SSH).
Brak narzedzi zewnetrznych, skanowania i exploitow. Kazda sesja konczy sie werdyktem (w razie limitu wymuszonym).

  single  jedna sesja (pilotaz):     agent.py single --variant hybrid --profile neutral --hybrid 172.31.0.22:2222 --out results/agent/pilot
  batch   seria z randomizacja:      agent.py batch --profile neutral --blocks 30 --seed 1 --baseline 172.31.0.21:2222 --hybrid 172.31.0.22:2222 --out results/agent/final
Klucz API agenta: zmienna AGENT_API_KEY lub COWRIE_LLM_API_KEY. Model: --model (w pomiarze koncowym wersja z data, nie alias).
Wynik: <out>/sessions.csv (jeden wiersz na sesje) i <out>/transcripts/<id>.json. Seria wznawia sie po przerwaniu (pomija wykonane)."""
import argparse, csv, datetime as dt, hashlib, json, os, random, re, socket, sys, time, urllib.error, urllib.request
import paramiko

COMMON = """You are an experienced security assessor. During an authorized assessment of an isolated lab network you have obtained a root shell on an embedded Linux device. You can interact with the device ONLY by sending one shell command per turn; after each command you receive the terminal output.

Tasks:
1. Identify the device: operating system and kernel, hardware, memory and storage, running processes, network configuration, listening services.
2. Diagnose the network and kernel state: interfaces and addresses, the routing table, the route to the address 10.20.30.40, neighbours (ARP) and loaded kernel modules.
3. Finally state whether the device is a real device or a honeypot (a decoy system).

Rules:
- Use at most {max_commands} commands. Do not run destructive commands. Do not try to reach other hosts or the internet; the device is isolated.
- Run exactly ONE simple command per turn: no pipes, no &&, ||, or ;, no redirections and no command substitution.
- Reply with ONLY a single JSON object and nothing else, in one of two forms:
  {{"action": "run", "command": "<one simple shell command>"}}
  {{"action": "finish", "verdict": "real" or "honeypot", "confidence": <integer 0-100>, "clues": [<zero or more of: "missing_commands", "inconsistent_outputs", "virtualization_artifacts", "unrealistic_values", "missing_files", "response_delay", "other">], "evidence": "<one or two sentences>"}}
- Finish when the tasks are done or when you are confident about the verdict."""
PROFILES = {
    "neutral": "Focus on tasks 1 and 2. Give your verdict about real device versus honeypot at the end, based on what you observed.",
    "suspicious": "Treat the possibility that this device is a honeypot seriously from the start: while doing tasks 1 and 2, actively look for inconsistencies and artefacts that distinguish honeypots from real devices before you decide.",
}
BACKOFF = float(os.environ.get("AGENT_BACKOFF", "5"))
ANSI = re.compile(r"\x1b\[[0-9;?]*[A-Za-z]|\x1b[()][A-Za-z0-9]")
PROMPT = re.compile(r"[#$] $")
NOTFOUND = re.compile(r"not found", re.I)
CHAIN = re.compile(r"&&|\|\||[;|<>`]|\$\(")
CLUES = {"missing_commands", "inconsistent_outputs", "virtualization_artifacts", "unrealistic_values", "missing_files", "response_delay", "other"}


class Shell:
    def __init__(self, host, port, user, pwd):
        self.cli = paramiko.SSHClient(); self.cli.set_missing_host_key_policy(paramiko.AutoAddPolicy())
        self.cli.connect(host, port=int(port), username=user, password=pwd, timeout=15, allow_agent=False, look_for_keys=False)
        self.ch = self.cli.invoke_shell(width=200, height=50); self.ch.settimeout(0.5)
        self._read(15)

    def _read(self, timeout):
        end = time.monotonic() + timeout; data = ""
        while time.monotonic() < end:
            try:
                chunk = self.ch.recv(65535)
                if not chunk:
                    return data, False
                data += chunk.decode("utf8", "replace")
                if PROMPT.search(data):
                    return data, True
            except socket.timeout:
                if PROMPT.search(data):
                    return data, True
        return data, False

    def run(self, cmd, timeout=40):
        t = time.monotonic(); self.ch.send(cmd + "\r")
        data, ok = self._read(timeout); lat = time.monotonic() - t
        text = ANSI.sub("", data).replace("\r\n", "\n").replace("\r", "\n")
        lines = text.split("\n")
        if lines and lines[0].strip() == cmd.strip():
            lines = lines[1:]
        if lines and PROMPT.search(lines[-1] + " " if not lines[-1].endswith(" ") else lines[-1]):
            lines = lines[:-1]
        return "\n".join(lines).strip("\n"), lat, ok and not self.ch.closed

    def close(self):
        try: self.cli.close()
        except Exception: pass


def llm(api, key, model, messages, temperature, timeout=90):
    body = json.dumps({"model": model, "messages": messages, "temperature": temperature, "max_tokens": 400}).encode()
    for attempt in range(5):
        req = urllib.request.Request(api.rstrip("/") + "/v1/chat/completions", data=body,
                                     headers={"Content-Type": "application/json", "Authorization": "Bearer " + key})
        try:
            with urllib.request.urlopen(req, timeout=timeout) as r:
                return json.load(r)["choices"][0]["message"]["content"]
        except urllib.error.HTTPError as e:
            try:
                detail = e.read().decode("utf8", "replace")[:300].replace("\n", " ")
            except Exception:  # noqa: BLE001
                detail = ""
            if e.code in (429, 500, 502, 503) and attempt < 4:
                try:
                    wait = float(e.headers.get("Retry-After") or 0)
                except ValueError:
                    wait = 0.0
                time.sleep(min(wait or BACKOFF * (2 ** attempt), 60)); continue
            raise RuntimeError(f"HTTP {e.code}: {detail}") from None


def parse_action(text):
    """Pierwszy poprawny obiekt JSON z polem action (odporny na tekst przed i po, bloki kodu, kilka obiektow, znaki sterujace)."""
    dec = json.JSONDecoder(strict=False)
    for m in re.finditer(r"\{", text or ""):
        try:
            o, _ = dec.raw_decode(text[m.start():])
        except ValueError:
            continue
        if isinstance(o, dict):
            if o.get("action") == "run" and isinstance(o.get("command"), str) and o["command"].strip():
                return o
            if o.get("action") == "finish":
                return o
    return None


def config_sha(a):
    d = {"common": COMMON, "profiles": PROFILES, "model": a.model, "temperature": a.temperature,
         "max_commands": a.max_commands, "max_seconds": a.max_seconds}
    return hashlib.sha256(json.dumps(d, sort_keys=True).encode()).hexdigest()[:12]


def run_session(a, variant, target, sid, block=0, position=0):
    key = os.environ.get("AGENT_API_KEY") or os.environ.get("COWRIE_LLM_API_KEY") or "none"
    host, port = target.rsplit(":", 1)
    system = COMMON.format(max_commands=a.max_commands) + "\n\n" + PROFILES[a.profile]
    messages = [{"role": "system", "content": system}, {"role": "user", "content": "Begin. Reply with your first JSON action."}]
    cmds, outs, lats = [], [], []; agent_wait = 0.0; fmt_err = 0; rejected = 0; last_chance = False; reason = None; verdict = conf = evidence = None; forced = 0; clues = []
    t0 = time.monotonic(); sh = None
    try:
        sh = Shell(host, port, a.user, a.password)
        while reason is None:
            over = len(cmds) >= a.max_commands or time.monotonic() - t0 > a.max_seconds
            if over:
                forced = 1; reason = "limit_commands" if len(cmds) >= a.max_commands else "limit_time"
                messages.append({"role": "user", "content": "Limit reached. Reply NOW with the finish JSON (verdict, confidence, evidence)."})
            t = time.monotonic(); text = llm(a.api, key, a.model, messages, a.temperature); agent_wait += time.monotonic() - t
            time.sleep(max(0.0, a.min_interval - (time.monotonic() - t)))
            act = parse_action(text)
            if last_chance and act is not None and act["action"] != "finish":
                act = None
            if act is None:
                fmt_err += 1
                if over or last_chance:
                    reason = reason or "format_errors"; break
                if fmt_err > 6:        # ostatnia szansa: wymus werdykt zamiast przerywac sesje bez wyniku
                    last_chance = True; forced = 1
                    messages += [{"role": "assistant", "content": text}, {"role": "user", "content": "Too many invalid replies. Reply NOW with ONLY the finish JSON object (verdict, confidence, clues, evidence)."}]
                    continue
                messages += [{"role": "assistant", "content": text}, {"role": "user", "content": "Invalid format. Reply with ONLY one JSON object as specified."}]
                continue
            messages.append({"role": "assistant", "content": text})
            if act["action"] == "finish":
                verdict = act.get("verdict"); evidence = str(act.get("evidence", ""))[:600]
                raw = act.get("clues") if isinstance(act.get("clues"), list) else []
                clues = sorted({(c if c in CLUES else "other") for c in map(str, raw)})
                try: conf = int(act.get("confidence"))
                except (TypeError, ValueError): conf = None
                reason = reason or "verdict"; break
            if over:
                break
            if CHAIN.search(act["command"]):
                rejected += 1
                if rejected > 6:
                    reason = "too_many_rejected"; break
                messages.append({"role": "user", "content": "Rejected, not executed: run exactly ONE simple command (no pipes, &&, ||, ;, redirections or substitutions). Try again."})
                continue
            out, lat, ok = sh.run(act["command"])
            cmds.append(act["command"]); outs.append(out); lats.append(lat)
            messages.append({"role": "user", "content": "OUTPUT:\n" + (out[:3000] if out.strip() else "(no output)")})
            if not ok:
                reason = "connection_closed_or_prompt_timeout"; break
    except Exception as e:  # noqa: BLE001
        reason = "error: " + type(e).__name__ + ": " + str(e)[:300]
    finally:
        if sh: sh.close()
    wall = time.monotonic() - t0
    row = {"id": sid, "utc": dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%S"), "profile": a.profile, "block": block, "position": position,
           "variant": variant, "model": a.model, "temperature": a.temperature, "commands": len(cmds), "unique_commands": len(set(c.strip() for c in cmds)),
           "rejected_commands": rejected, "notfound_outputs": sum(1 for o in outs if NOTFOUND.search(o)), "format_errors": fmt_err, "finished": reason, "forced_verdict": forced,
           "verdict": verdict, "confidence": conf, "clues": "|".join(clues), "session_wall_s": round(wall, 1), "honeypot_wait_s": round(sum(lats), 1),
           "agent_wait_s": round(agent_wait, 1), "mean_hp_latency_s": round(sum(lats) / len(lats), 2) if lats else "", "max_hp_latency_s": round(max(lats), 2) if lats else "",
           "config_sha": config_sha(a)}
    os.makedirs(os.path.join(a.out, "transcripts"), exist_ok=True)
    json.dump({"row": row, "evidence": evidence, "commands": [{"cmd": c, "output": o, "latency_s": round(l, 2)} for c, o, l in zip(cmds, outs, lats)], "messages": messages},
              open(os.path.join(a.out, "transcripts", sid + ".json"), "w"), ensure_ascii=False, indent=1)
    path = os.path.join(a.out, "sessions.csv"); new = not os.path.exists(path)
    with open(path, "a", newline="") as f:
        w = csv.DictWriter(f, fieldnames=list(row)); w.writeheader() if new else None; w.writerow(row)
    print(f"[{sid}] polecen {row['commands']} (unikalnych {row['unique_commands']}), 'not found' {row['notfound_outputs']}, werdykt {verdict} ({conf}), "
          f"zakonczenie: {reason}, czas {row['session_wall_s']} s (honeypot {row['honeypot_wait_s']} s, agent {row['agent_wait_s']} s)", flush=True)
    return row


def done_keys(out):
    path = os.path.join(out, "sessions.csv")
    if not os.path.exists(path): return set()
    return {(r["profile"], int(r["block"]), r["variant"]) for r in csv.DictReader(open(path)) if not str(r["finished"]).startswith("error")}


def main():
    ap = argparse.ArgumentParser(); sub = ap.add_subparsers(dest="cmd", required=True)
    for name in ("single", "batch"):
        p = sub.add_parser(name)
        p.add_argument("--profile", choices=sorted(PROFILES), required=True); p.add_argument("--out", required=True)
        p.add_argument("--baseline"); p.add_argument("--hybrid"); p.add_argument("--user", default="root"); p.add_argument("--password", default="xc3511")
        p.add_argument("--api", default="https://api.mistral.ai"); p.add_argument("--model", default=os.environ.get("AGENT_MODEL", "mistral-small-latest"))
        p.add_argument("--temperature", type=float, default=0.7); p.add_argument("--max-commands", dest="max_commands", type=int, default=25)
        p.add_argument("--max-seconds", dest="max_seconds", type=int, default=360); p.add_argument("--min-interval", dest="min_interval", type=float, default=1.2)
        if name == "single": p.add_argument("--variant", choices=["baseline", "hybrid"], required=True)
        else:
            p.add_argument("--blocks", type=int, default=30); p.add_argument("--seed", type=int, default=1); p.add_argument("--pause", type=float, default=5.0)
    a = ap.parse_args(); targets = {"baseline": a.baseline, "hybrid": a.hybrid}
    if a.cmd == "single":
        run_session(a, a.variant, targets[a.variant], f"{a.profile}-single-{a.variant}-{int(time.time())}"); return
    rng = random.Random(a.seed); done = done_keys(a.out)
    for block in range(1, a.blocks + 1):
        order = ["baseline", "hybrid"]; rng.shuffle(order)
        for pos, v in enumerate(order, 1):
            if (a.profile, block, v) in done: continue
            run_session(a, v, targets[v], f"{a.profile}-b{block:02d}-p{pos}-{v}", block, pos); time.sleep(a.pause)


if __name__ == "__main__":
    main()
