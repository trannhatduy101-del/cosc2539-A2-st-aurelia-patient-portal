"""Static PNG charts for the report (light background, validated categorical palette)."""
from pathlib import Path

import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt  # noqa: E402

TEXT, MUTED, GRID = "#191919", "#666666", "#e6e6e6"
SERIES = ["#257de0", "#f47230", "#00b894"]
SEQ = ["#e8f1fc", "#b9d4f5", "#7fb0ec", "#4a8fe3", "#257de0", "#1a5aa6"]


def _style(ax):
    for s in ("top", "right"):
        ax.spines[s].set_visible(False)
    for s in ("left", "bottom"):
        ax.spines[s].set_color(GRID)
    ax.tick_params(colors=MUTED, labelsize=9)
    ax.yaxis.label.set_color(MUTED)
    ax.xaxis.label.set_color(MUTED)


def shapley_chart(phis, out: Path):
    """Grouped horizontal bars: each layer's share of the protection under three measures."""
    games = list(phis)
    layers = list(next(iter(phis.values())))
    fig, ax = plt.subplots(figsize=(7.2, 3.6), dpi=200)
    h = 0.26
    for gi, g in enumerate(games):
        total = sum(phis[g].values()) or 1
        vals = [phis[g][L] / total * 100 for L in layers]
        ys = [i + (gi - 1) * (h + 0.02) for i in range(len(layers))]
        ax.barh(ys, vals, height=h, color=SERIES[gi], label=g, edgecolor="white", linewidth=1)
        for y, v in zip(ys, vals):
            if True:
                ax.text(v + 0.6, y, f"{v:.0f}%", va="center", fontsize=7.5, color=TEXT)
    ax.set_yticks(range(len(layers)))
    ax.set_yticklabels(layers, color=TEXT, fontsize=10)
    ax.invert_yaxis()
    ax.set_xlabel("Share of total protection (Shapley value, %)")
    ax.grid(axis="x", color=GRID, linewidth=0.8)
    ax.set_axisbelow(True)
    _style(ax)
    ax.legend(frameon=False, fontsize=8, loc="lower right", labelcolor=TEXT)
    ax.set_title("Contribution of each layer over all 32 layer combinations", fontsize=11, color=TEXT, loc="left")
    fig.tight_layout()
    out.parent.mkdir(exist_ok=True)
    fig.savefig(out)
    plt.close(fig)


def coverage_chart(classes, configs, matrix, fp, out: Path):
    """Heatmap: share of live variants each single layer stops, plus a false-positive row."""
    rows = classes + ["Legitimate inputs wrongly blocked"]
    fig, ax = plt.subplots(figsize=(7.4, 3.4), dpi=200)
    for i, c in enumerate(rows):
        for j, lab in enumerate(configs):
            v = fp[lab] if c == rows[-1] else matrix[(c, lab)]
            if c == rows[-1]:
                color = "#fbe3d6" if v > 0 else "#f7f7f7"
            else:
                color = SEQ[min(int(v * (len(SEQ) - 1) + 0.5), len(SEQ) - 1)]
            ax.add_patch(plt.Rectangle((j + 0.03, i + 0.05), 0.94, 0.9, color=color, linewidth=0))
            ax.text(j + 0.5, i + 0.5, f"{v:.0%}", ha="center", va="center", fontsize=9,
                    color="white" if (c != rows[-1] and v >= 0.75) else TEXT)
    ax.set_xlim(0, len(configs))
    ax.set_ylim(len(rows), 0)
    ax.set_xticks([j + 0.5 for j in range(len(configs))])
    ax.set_xticklabels(configs, fontsize=9, color=TEXT)
    ax.set_yticks([i + 0.5 for i in range(len(rows))])
    ax.set_yticklabels(rows, fontsize=9, color=TEXT)
    ax.tick_params(length=0)
    for s in ax.spines.values():
        s.set_visible(False)
    ax.axhline(len(classes), color="white", linewidth=4)
    ax.set_title("Attack variants stopped, and legitimate inputs wrongly blocked", fontsize=10, color=TEXT)
    fig.tight_layout()
    out.parent.mkdir(exist_ok=True)
    fig.savefig(out)
    plt.close(fig)


def timing_chart(groups, out: Path):
    """Strip + box plot of login response times, real vs non-existent usernames, before and after the fix."""
    fig, ax = plt.subplots(figsize=(7.2, 3.4), dpi=200)
    labels = list(groups)
    for i, lab in enumerate(labels):
        for k, (name, vals) in enumerate(groups[lab].items()):
            x = i * 2.6 + k
            bp = ax.boxplot([vals], positions=[x], widths=0.55, showfliers=False, patch_artist=True)
            for b in bp["boxes"]:
                b.set(facecolor="white", edgecolor=SERIES[k], linewidth=1.5)
            for part in ("whiskers", "caps", "medians"):
                for ln in bp[part]:
                    ln.set(color=SERIES[k], linewidth=1.5)
            jitter = [x + ((j % 7) - 3) * 0.05 for j in range(len(vals))]
            ax.scatter(jitter, vals, s=9, color=SERIES[k], alpha=0.55, linewidths=0, zorder=3)
    ax.set_xticks([i * 2.6 + k for i in range(len(labels)) for k in (0, 1)])
    ax.set_xticklabels([n for g in labels for n in groups[g]], fontsize=9, color=TEXT)
    top = max(max(v) for g in groups.values() for v in g.values())
    for i, lab in enumerate(labels):
        ax.text(i * 2.6 + 0.5, top * 1.12, lab, ha="center", fontsize=9.5, color=TEXT, weight="bold")
    ax.set_ylim(0, top * 1.22)
    ax.set_ylabel("Login response time (ms)")
    ax.grid(axis="y", color=GRID, linewidth=0.8)
    ax.set_axisbelow(True)
    _style(ax)
    ax.set_title("Username enumeration by timing: wrong password for a real vs a fake account",
                 fontsize=10, color=TEXT, loc="left")
    fig.tight_layout()
    out.parent.mkdir(exist_ok=True)
    fig.savefig(out)
    plt.close(fig)
