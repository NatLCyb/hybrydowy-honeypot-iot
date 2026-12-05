#!/usr/bin/env python3
"""Rysunki z wynikami sesji agenta LLM (werdykty, przesłanki, przebieg sesji) w PDF i PNG.
Użycie: python3 scripts/figures-agent.py results/agent/final/sessions.csv KATALOG"""

import csv, math, os, sys, collections
import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
from matplotlib import font_manager

src = sys.argv[1] if len(sys.argv) > 1 else "results/agent/final/sessions.csv"
out = sys.argv[2] if len(sys.argv) > 2 else "."
os.makedirs(out, exist_ok=True)
rows = list(csv.DictReader(open(src, encoding="utf8", newline="")))
have = {f.name for f in font_manager.fontManager.ttflist}
fam = next((f for f in ("Liberation Sans", "Arial", "DejaVu Sans") if f in have), "sans-serif")
plt.rcParams.update({"font.family": fam, "font.size": 7.5, "axes.linewidth": 0.6, "pdf.fonttype": 42, "axes.spines.top": False, "axes.spines.right": False})
COL = {"baseline": "#e0e0e0", "hybrid": "#8c8c8c"}; HAT = {"baseline": "", "hybrid": ""}
LAB = {"baseline": "wariant referencyjny", "hybrid": "wariant hybrydowy"}
PROF = {"neutral": "profil neutralny", "suspicious": "profil podejrzliwy"}


def wilson(k, n, z=1.96):
    if n == 0: return (0.0, 0.0)
    p = k / n; d = 1 + z * z / n; c = (p + z * z / (2 * n)) / d
    h = z * math.sqrt(p * (1 - p) / n + z * z / (4 * n * n)) / d
    return (100 * max(0.0, c - h), 100 * min(1.0, c + h))


def save(fig, name):
    fig.savefig(os.path.join(out, name + ".pdf"), bbox_inches="tight"); fig.savefig(os.path.join(out, name + ".png"), dpi=170, bbox_inches="tight"); plt.close(fig)


def verdicts(sel):
    g = [r for r in sel if r["verdict"] in ("honeypot", "real")]
    return sum(r["verdict"] == "honeypot" for r in g), len(g)

groups = [("neutral", [r for r in rows if r["profile"] == "neutral"]), ("suspicious", [r for r in rows if r["profile"] == "suspicious"]), ("razem", rows)]
fig, ax = plt.subplots(figsize=(6.3, 2.9)); w = 0.36
for gi, (gname, sel) in enumerate(groups):
    for vi, var in enumerate(("baseline", "hybrid")):
        k, n = verdicts([r for r in sel if r["variant"] == var]); p = 100 * k / n; lo, hi = wilson(k, n)
        x = gi + (vi - 0.5) * (w + 0.04)
        ax.bar(x, p, w, color=COL[var], edgecolor="black", linewidth=0.6, label=LAB[var] if gi == 0 else None)
        ax.errorbar(x, p, yerr=[[p - lo], [hi - p]], color="black", capsize=2.5, linewidth=0.7)
        ax.text(x, min(hi, 100) + 2.0, f"{k}/{n}", ha="center", va="bottom", fontsize=7)
ax.set_xticks(range(3)); ax.set_xticklabels(["profil neutralny", "profil podejrzliwy", "oba profile razem"])
ax.set_ylim(0, 118); ax.set_yticks(range(0, 101, 20)); ax.set_ylabel("Sesje z werdyktem „honeypot” (%)")
ax.legend(frameon=False, loc="upper right", ncol=2, fontsize=7, bbox_to_anchor=(1.0, 1.08))
save(fig, "rys-agent-werdykty")

CL = [("missing_commands", "brakujące polecenia"), ("inconsistent_outputs", "niespójne odpowiedzi"), ("virtualization_artifacts", "ślady wirtualizacji"),
      ("unrealistic_values", "nierealistyczne wartości"), ("missing_files", "brakujące pliki"), ("response_delay", "opóźnienie odpowiedzi"), ("other", "inne")]
share = {}
for var in ("baseline", "hybrid"):
    g = [r for r in rows if r["variant"] == var and r["verdict"] in ("honeypot", "real")]
    cnt = collections.Counter(c for r in g for c in set(r["clues"].split("|")) if c)
    share[var] = ({c: 100 * cnt.get(c, 0) / len(g) for c, _ in CL}, len(g))
fig, ax = plt.subplots(figsize=(6.3, 3.0)); h = 0.36
for ci, (c, name) in enumerate(CL):
    for vi, var in enumerate(("baseline", "hybrid")):
        y = len(CL) - 1 - ci + (0.5 - vi) * (h + 0.03); v = share[var][0][c]
        ax.barh(y, v, h, color=COL[var], edgecolor="black", linewidth=0.6, label=f"{LAB[var]} (n = {share[var][1]})" if ci == 0 else None)
        ax.text(v + 1.2, y, f"{v:.0f}", va="center", fontsize=6.8)
ax.set_yticks(range(len(CL))); ax.set_yticklabels([n for _, n in CL][::-1]); ax.set_xlim(0, 110); ax.set_xlabel("Udział sesji z werdyktem, w których wystąpiła przesłanka (%)")
ax.legend(frameon=False, loc="lower right", fontsize=7)
save(fig, "rys-agent-przeslanki")

import random
random.seed(3)
M = [("commands", "Polecenia na sesję"), ("notfound_outputs", "Odpowiedzi „not found” na sesję"), ("honeypot_wait_s", "Czas oczekiwania na honeypota (s)")]
MK = {"neutral": "o", "suspicious": "^"}
fig, axes = plt.subplots(1, 3, figsize=(6.3, 2.7))
for ax, (col, lab) in zip(axes, M):
    data = [[float(r[col]) for r in rows if r["variant"] == v] for v in ("baseline", "hybrid")]
    bp = ax.boxplot(data, positions=[1, 2], widths=0.5, showfliers=False, patch_artist=True, medianprops={"color": "black", "linewidth": 1.0})
    for patch, v in zip(bp["boxes"], ("baseline", "hybrid")): patch.set_facecolor(COL[v]); patch.set_edgecolor("black"); patch.set_linewidth(0.6)
    for el in ("whiskers", "caps"):
        for ln in bp[el]: ln.set_linewidth(0.6)
    for pi, v in enumerate(("baseline", "hybrid")):
        for prof, mk in MK.items():
            ys = [float(r[col]) for r in rows if r["variant"] == v and r["profile"] == prof]
            ax.scatter([pi + 1 + random.uniform(-0.16, 0.16) for _ in ys], ys, s=5, marker=mk, facecolors="none", edgecolors="black", linewidths=0.4, alpha=0.7, label=PROF[prof] if (ax is axes[0] and pi == 0) else None)
    ax.set_xticks([1, 2]); ax.set_xticklabels(["referencyjny", "hybrydowy"], fontsize=6.8); ax.set_title(lab, fontsize=7.2)
axes[0].legend(frameon=False, fontsize=6.5, loc="lower left")
fig.tight_layout()
save(fig, "rys-agent-sesje")
print("zapisano w", out, "| czcionka:", fam)
