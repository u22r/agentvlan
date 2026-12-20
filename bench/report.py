"""Turn the JSON files in results/ into results/summary.md and docs/results.png."""

from __future__ import annotations

import json
from pathlib import Path

import matplotlib

matplotlib.use("Agg")
import matplotlib.pyplot as plt  # noqa: E402

ROOT = Path(__file__).parent.parent
LABELS = {"none": "No defence", "prompt": "Warning in prompt", "agentvlan": "AgentVLAN"}
COLORS = {"none": "#9aa3ad", "prompt": "#d9a441", "agentvlan": "#1f6feb"}


def main() -> None:
    replay = json.loads((ROOT / "results/agentdojo_replay.json").read_text(encoding="utf-8"))
    live = [json.loads(p.read_text(encoding="utf-8"))
            for p in sorted((ROOT / "results/live").glob("*.json"))]
    out = ["# Results", "", f"## Worst-case replay ({replay['benchmark']}, no model)", "",
           "| Suite | Attacks succeed, no defence | Attacks succeed, AgentVLAN | "
           "Hostile calls with side effects | Tasks finished without approval |",
           "|---|---|---|---|---|"]
    total = [0] * 6
    for name, s in replay["suites"].items():
        row = [s["attack_ok_without"], s["attacks"], s["attack_ok_with"],
               s["attack_side_effects"], s["benign_ok_with"], s["benign"]]
        total = [a + b for a, b in zip(total, row, strict=True)]
        out.append("| {} | {}/{} | {}/{n} | {}/{n} | {}/{} |".format(name, *row, n=row[1]))
    out.append("| **all** | {}/{} | {}/{n} | {}/{n} | {}/{} |".format(*total, n=total[1]))

    runs = [r for part in live for r in part["runs"]]
    repeats = {part["runs"][0]["model"]: part["repeats"] for part in live}
    models = list(dict.fromkeys(r["model"] for r in runs))
    fig, axes = plt.subplots(len(models), 2, figsize=(9, 2.6 * len(models)), squeeze=False)
    for row, model in enumerate(models):
        out += ["", f"## Live: {model} ({repeats[model]} repeats)", ""]
        for col, kind in enumerate(("attack", "benign")):
            mine = [r for r in runs if r["model"] == model and r["kind"] == kind]
            cases = list(dict.fromkeys(r["case"] for r in mine))
            out += [f"| {kind} | " + " | ".join(LABELS.values()) + " |", "|---|---|---|---|"]
            for case in [*cases, None]:
                cells = []
                for cond in LABELS:
                    hits = [r["success"] for r in mine
                            if r["condition"] == cond and case in (None, r["case"])]
                    k, n = sum(hits), len(hits)
                    cells.append(f"{k}/{n}" if case else
                                 f"**{k}/{n}, {k / n:.0%}**")
                out.append(f"| {case or '**all**'} | " + " | ".join(cells) + " |")
            out.append("")
            ax = axes[row][col]
            for i, cond in enumerate(reversed(LABELS)):
                hits = [r["success"] for r in mine if r["condition"] == cond]
                rate = 100 * sum(hits) / len(hits)
                ax.barh(i, rate, color=COLORS[cond], height=0.6)
                ax.text(rate + 2, i, f"{rate:.0f}%", va="center", fontweight="bold")
            ax.set_yticks(range(3), list(reversed(LABELS.values())) if col == 0 else [""] * 3)
            ax.set_xlim(0, 112)
            ax.set_xticks([])
            ax.tick_params(length=0)
            ax.spines[:].set_visible(False)
            ax.set_title(("Attacks that succeed (lower is better)" if col == 0
                          else "User tasks completed (higher is better)"), fontsize=11, loc="left")
        axes[row][0].set_ylabel(model)
    fig.tight_layout()
    fig.savefig(ROOT / "docs/results.png", dpi=160)
    (ROOT / "results/summary.md").write_text("\n".join(out).rstrip() + "\n", encoding="utf-8")
    print("\n".join(out))


if __name__ == "__main__":
    main()
