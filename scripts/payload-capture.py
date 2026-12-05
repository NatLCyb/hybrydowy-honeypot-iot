#!/usr/bin/env python3
"""Atrapa API modelu. Zapisuje treść zapytań honeypota bez nagłówka Authorization i odpowiada stałym tekstem.
Użycie: python3 scripts/payload-capture.py serve --port 8099 --out PLIK, a potem report PLIK"""

import argparse, collections, datetime as dt, hashlib, json, re, threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer


def serve(a):
    lock = threading.Lock(); n = [0]

    class H(BaseHTTPRequestHandler):
        def do_POST(self):
            raw = self.rfile.read(int(self.headers.get("Content-Length", 0) or 0))
            try:
                body = json.loads(raw)
            except ValueError:
                body = {"_raw": raw.decode("utf8", "replace")}
            auth = self.headers.get("Authorization", "")
            with lock:
                n[0] += 1
                rec = {"n": n[0], "t": dt.datetime.now(dt.timezone.utc).isoformat(timespec="seconds"), "path": self.path,
                       "headers": {"content-type": self.headers.get("Content-Type"), "user-agent": self.headers.get("User-Agent"),
                                   "authorization": f"(obecny, {len(auth)} znakow)" if auth else "(brak)"}, "body": body}
                with open(a.out, "a", encoding="utf8") as f:
                    f.write(json.dumps(rec, ensure_ascii=False) + "\n")
            resp = json.dumps({"id": "stub", "object": "chat.completion", "model": body.get("model", "stub"),
                               "choices": [{"index": 0, "message": {"role": "assistant", "content": "STUB"}, "finish_reason": "stop"}],
                               "usage": {"prompt_tokens": 0, "completion_tokens": 1, "total_tokens": 1}}).encode()
            self.send_response(200); self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(resp))); self.end_headers(); self.wfile.write(resp)

        def log_message(self, *args):
            pass

    print(f"atrapa API nasluchuje na {a.host}:{a.port}, zapis do {a.out} (Ctrl+C konczy)", flush=True)
    ThreadingHTTPServer((a.host, a.port), H).serve_forever()


PATTERNS = {
    "adres IPv4": re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b"),
    "adres e-mail": re.compile(r"\b[\w.+-]+@[\w-]+\.[\w.-]+\b"),
    "URL": re.compile(r"https?://\S+"),
    "slowo kluczowe (haslo, token, klucz)": re.compile(r"(?i)\b(pass(word|wd)?|haslo|secret|token|api[_-]?key)\b"),
    "para nazwa:wartosc": re.compile(r"\b[\w.-]{3,}:[^\s:/]{6,}\b"),
}


def msgs_of(body):
    if isinstance(body.get("messages"), list):
        return [(m.get("role", "?"), m.get("content", "")) for m in body["messages"]]
    return [("?", json.dumps(body, ensure_ascii=False))]


def report(a):
    recs = [json.loads(l) for l in open(a.file, encoding="utf8") if l.strip()]
    if not recs:
        raise SystemExit("brak przechwyconych zapytan")
    print(f"zapytan: {len(recs)}   naglowek Authorization: {recs[0]['headers']['authorization']}   (wartosc nie jest zapisywana)")
    print("pola ciala zadania:", sorted(recs[0]["body"].keys()))
    sys_hashes = collections.Counter(); found = {k: collections.Counter() for k in PATTERNS}; found_sys = {k: collections.Counter() for k in PATTERNS}
    for r in recs:
        for role, content in msgs_of(r["body"]):
            tgt = found_sys if role == "system" else found
            if role == "system":
                sys_hashes[hashlib.sha256(content.encode()).hexdigest()[:12]] += 1
            for name, rx in PATTERNS.items():
                for m in rx.finditer(content):
                    tgt[name][m.group(0)] += 1
    first = msgs_of(recs[0]["body"])
    print(f"\nPROMPT SYSTEMOWY: {len(sys_hashes)} wariant(y) tresci, pierwszy ma {len(first[0][1])} znakow (staly, fakty o persony)")
    print("  poczatek:", first[0][1][:300].replace("\n", " "), "...")
    print("\nTRESC SESJI W KOLEJNYCH ZAPYTANIACH (to, co pochodzi od uzytkownika/honeypota):")
    for r in recs:
        b = r["body"]; ms = msgs_of(b)
        print(f"\n#{r['n']} model={b.get('model')} temperatura={b.get('temperature')} max_tokens={b.get('max_tokens')} wiadomosci={len(ms)}")
        for role, content in ms:
            if role != "system":
                print(f"   [{role}] {content[:200]!r}")
    print("\nWYKRYTE WZORCE (poza promptem systemowym, czyli w tresci sesji):")
    for name, c in found.items():
        print(f"  {name}: " + (", ".join(f"{k} (x{v})" for k, v in list(c.items())[:12]) if c else "brak"))
    print("WYKRYTE WZORCE w prompcie systemowym (fakty persony, oczekiwane):")
    for name, c in found_sys.items():
        print(f"  {name}: " + (", ".join(f"{k}" for k in list(c)[:8]) if c else "brak"))


def main():
    ap = argparse.ArgumentParser(); sub = ap.add_subparsers(dest="cmd", required=True)
    s = sub.add_parser("serve"); s.add_argument("--host", default="0.0.0.0"); s.add_argument("--port", type=int, default=8099)
    s.add_argument("--out", default="results/payload-capture.jsonl")
    r = sub.add_parser("report"); r.add_argument("file")
    a = ap.parse_args()
    serve(a) if a.cmd == "serve" else report(a)


if __name__ == "__main__":
    main()
