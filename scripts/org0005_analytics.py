"""ORG-0005 analytics: EDA and evaluation for the one organisation the app is set up for.

No model is trained here. The deployed models in models/ (trained on ORG-0004 + ORG-0005
training windows) are scored on ORG-0005's rows only, with their saved thresholds.
This is a per-organisation breakdown of the same test window; no setting is chosen from it.

Features are rebuilt from ORG-0005 rows alone. This gives the same values as the full build,
because context features are computed per organisation and every other input is per row.

Outputs:
  reports/metrics/org0005.json
  reports/org0005_summary.md
  reports/figures/org5_*.png

Run:  .venv/Scripts/python scripts/org0005_analytics.py
"""
from __future__ import annotations

import json
import sys
import time
from pathlib import Path

import duckdb
import joblib
import matplotlib

matplotlib.use("Agg")
import matplotlib.pyplot as plt  # noqa: E402
import numpy as np  # noqa: E402
import pandas as pd  # noqa: E402
from sklearn.metrics import precision_recall_curve  # noqa: E402

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from evidentia.ml.config import CUTOFFS, LABELS, METRICS_DIR, MODELS_DIR, SIGNALS_PARQUET  # noqa: E402
from evidentia.ml.data import LOAD_COLS, build_dataset  # noqa: E402
from evidentia.ml.evaluate import binary_report, multiclass_report  # noqa: E402
from evidentia.ml.features import mask_digits  # noqa: E402

ORG = "ORG-0005"
FIG = ROOT / "reports" / "figures"
S2 = ("suspicious", "malicious")

COLOR = {"benign": "#2a78d6", "suspicious": "#eb6834", "malicious": "#1baf7a"}
INK, INK2, MUTED, GRID, AXIS, SURF = "#0b0b0b", "#52514e", "#898781", "#e1e0d9", "#c3c2b7", "#fcfcfb"
plt.rcParams.update({
    "figure.facecolor": SURF, "axes.facecolor": SURF, "savefig.facecolor": SURF,
    "axes.edgecolor": AXIS, "axes.labelcolor": INK2, "xtick.color": MUTED, "ytick.color": MUTED,
    "text.color": INK, "axes.grid": True, "grid.color": GRID, "grid.linewidth": 0.6,
    "axes.spines.top": False, "axes.spines.right": False, "font.size": 10,
    "axes.titlesize": 12, "axes.titleweight": "bold", "axes.titlelocation": "left", "legend.frameon": False,
})


def log(*a):
    print(time.strftime("%H:%M:%S"), *a, flush=True)


def save(fig, name):
    fig.tight_layout()
    fig.savefig(FIG / name, dpi=150)
    plt.close(fig)
    log("saved", name)


def pct(a, b):
    return round(100 * a / b, 2) if b else None


# ------------------------------------------------------------------------------------ data
log("loading", ORG)
con = duckdb.connect()
raw = con.execute(f"SELECT {', '.join(LOAD_COLS)} FROM '{SIGNALS_PARQUET.as_posix()}' WHERE org_id = ?", [ORG]).df()
for c in ["src_ip", "dst_ip", "src_port", "dst_port", "protocol", "action", "severity", "message_type", "message_sanitized"]:
    raw[c] = raw[c].replace("", np.nan)
ds = build_dataset(raw)
raw = raw.sort_values("timestamp", kind="stable").reset_index(drop=True)
assert (raw["artifact_id"].to_numpy() == ds["artifact_id"].to_numpy()).all()
log("rows", len(ds))

train, test = ~ds["is_test"], ds["is_test"]
lab = ds["label_binary"]
out: dict = {"organisation": ORG, "product": "Cisco ASA firewall and related network logs",
             "cutoff_utc": time.strftime("%Y-%m-%d %H:%M", time.gmtime(CUTOFFS[ORG])),
             "note": "Deployed models (trained on ORG-0004 + ORG-0005 training windows) scored on ORG-0005 rows "
                     "only, with their saved thresholds. No model trained or tuned here.",
             "eda": {}, "evaluation": {}}

# ------------------------------------------------------------------------------------ EDA (training window)
tr = ds.loc[train]
rtr = raw.loc[train.to_numpy()]
counts = tr["label_binary"].value_counts().reindex(LABELS, fill_value=0)
span_h = (raw["timestamp"].max() - raw["timestamp"].min()) / 3600
e = out["eda"]
e["rows_total"] = int(len(ds))
e["time_span_hours"] = round(float(span_h), 1)
e["train_rows"] = int(train.sum())
e["test_rows"] = int(test.sum())
e["train_labels"] = {l: {"rows": int(counts[l]), "pct": pct(counts[l], len(tr))} for l in LABELS}
e["split_sizes"] = {p: ds.loc[m, "label_binary"].value_counts().reindex(LABELS, fill_value=0).astype(int).to_dict()
                    for p, m in [("train", train), ("test", test)]}
e["incidents"] = {p: int(ds.loc[m & (lab == "malicious"), "incident"].nunique()) for p, m in [("train", train), ("test", test)]}
e["train_malicious_dropped_crossing_incidents"] = int(ds.loc[train, "drop_from_train"].sum())

# message types
mt = rtr.assign(message_type=rtr["message_type"].fillna("none")).groupby(["message_type", "label_binary"]).size().unstack(fill_value=0)
mt = mt.reindex(columns=LABELS, fill_value=0)
alerts = mt["suspicious"] + mt["malicious"]
top_alert = alerts.sort_values(ascending=False)
e["message_types_distinct"] = int(len(mt))
e["alert_rows_top_message_type"] = {"type": top_alert.index[0], "pct_of_alerts": pct(top_alert.iloc[0], alerts.sum())}
e["message_types_with_alerts"] = int((alerts > 0).sum())

# bursts
hours = pd.to_datetime(rtr["timestamp"], unit="s", utc=True).dt.hour
mal_h = hours[rtr["label_binary"] == "malicious"].value_counts()
e["malicious_peak_hour_utc"] = {"hour": int(mal_h.idxmax()), "pct_of_malicious": pct(mal_h.max(), mal_h.sum())}

# missingness
miss_cols = ["src_ip", "dst_ip", "src_port", "dst_port", "protocol", "action", "severity", "message_type"]
miss = {c: {l: round(float(rtr.loc[rtr["label_binary"] == l, c].isna().mean()), 4) for l in LABELS} for c in miss_cols}
e["missing_rate_by_label"] = miss

# duplicates / templates
txt = rtr["message_sanitized"].fillna("")
dup = txt.duplicated(keep=False)
e["duplicate_text_share"] = {l: round(float(dup[rtr["label_binary"] == l].mean()), 4) for l in LABELS}
mal_txt = txt[rtr["label_binary"] == "malicious"]
e["malicious_templates_digit_masked"] = int(mal_txt.map(mask_digits).nunique())
other = set(txt[rtr["label_binary"] != "malicious"])
e["malicious_rows_text_also_other_label_pct"] = pct(int(mal_txt.isin(other).sum()), len(mal_txt))
e["message_length_median"] = {l: float(txt[rtr["label_binary"] == l].str.len().median()) for l in LABELS}

# ---- EDA figures
fig, ax = plt.subplots(figsize=(6.5, 4))
bars = ax.bar(LABELS, counts.values, color=[COLOR[l] for l in LABELS], width=0.55)
ax.set_yscale("log")
for b, l in zip(bars, LABELS):
    ax.annotate(f"{counts[l]:,}\n({counts[l] / len(tr):.2%})", (b.get_x() + b.get_width() / 2, counts[l]),
                ha="center", va="bottom", fontsize=9, color=INK2, xytext=(0, 3), textcoords="offset points")
ax.set_ylim(1e2, 3e6)
ax.set_ylabel("rows (log scale)")
ax.set_title(f"ORG-0005 training window: {len(tr):,} rows")
ax.grid(axis="x", visible=False)
save(fig, "org5_01_class_distribution.png")

fig, ax = plt.subplots(figsize=(9, 4))
for l in LABELS:
    v = hours[rtr["label_binary"] == l].value_counts().reindex(range(24), fill_value=0)
    ax.plot(range(24), v / max(v.sum(), 1) * 100, lw=2, marker="o", ms=4, color=COLOR[l], label=l)
ax.set_xticks(range(0, 24, 2))
ax.set_xlabel("hour of day (UTC)")
ax.set_ylabel("% of that label's rows")
ax.set_title("ORG-0005: malicious activity comes in bursts")
ax.legend()
save(fig, "org5_02_hourly.png")

top = list(top_alert[top_alert > 0].index[:8])
fig, ax = plt.subplots(figsize=(9, 4.4))
left = np.zeros(len(top))
for l in ["suspicious", "malicious"]:
    v = mt.loc[top, l].to_numpy()
    ax.barh(top, v, left=left, color=COLOR[l], label=l, edgecolor=SURF, linewidth=1)
    left += v
ax.set_xscale("symlog")
ax.invert_yaxis()
ax.set_xlabel("alert rows (symlog scale)")
ax.set_title(f"ORG-0005: alert rows by event type ({e['alert_rows_top_message_type']['pct_of_alerts']}% are {top[0]})")
ax.legend(loc="lower right")
ax.grid(axis="y", visible=False)
save(fig, "org5_03_message_types.png")

mat = np.array([[miss[c][l] for l in LABELS] for c in miss_cols]) * 100
fig, ax = plt.subplots(figsize=(6, 4.6))
im = ax.imshow(mat, cmap="Blues", aspect="auto", vmin=0, vmax=100)
ax.set_xticks(range(3), LABELS)
ax.set_yticks(range(len(miss_cols)), miss_cols)
ax.grid(False)
for i in range(len(miss_cols)):
    for j in range(3):
        ax.text(j, i, f"{mat[i, j]:.0f}", ha="center", va="center", fontsize=8, color="#ffffff" if mat[i, j] > 55 else INK)
fig.colorbar(im, ax=ax, shrink=0.7, label="% missing")
ax.set_title("ORG-0005: missing fields by label (%)")
save(fig, "org5_04_missing_values.png")

fig, ax = plt.subplots(figsize=(7.5, 4))
data = [txt[rtr["label_binary"] == l].str.len().to_numpy() for l in LABELS]
bp = ax.boxplot(data, tick_labels=LABELS, showfliers=False, patch_artist=True, widths=0.5)
for p, l in zip(bp["boxes"], LABELS):
    p.set_facecolor(COLOR[l]); p.set_alpha(0.85); p.set_edgecolor(INK2)
for m in bp["medians"]:
    m.set_color(INK)
ax.set_ylabel("characters")
ax.set_title("ORG-0005: message length by label (outliers hidden)")
ax.grid(axis="x", visible=False)
save(fig, "org5_05_message_length.png")

fig, ax = plt.subplots(figsize=(8, 4))
x = np.arange(3)
for i, p in enumerate(["train", "test"]):
    v = [max(e["split_sizes"][p][l], 0.8) for l in LABELS]
    bars = ax.bar(x + (i - 0.5) * 0.38, v, 0.36, color=[COLOR[l] for l in LABELS], alpha=1 if p == "train" else 0.55,
                  label=f"{p} window", edgecolor=INK2 if p == "test" else SURF)
    for b, n in zip(bars, v):
        ax.annotate(f"{int(n):,}", (b.get_x() + b.get_width() / 2, n), ha="center", va="bottom", fontsize=8,
                    color=INK2, xytext=(0, 2), textcoords="offset points")
ax.set_xticks(x, LABELS)
ax.set_yscale("log")
ax.set_ylim(1e2, 3e6)
ax.set_ylabel("rows (log scale)")
ax.set_title(f"ORG-0005 split at {out['cutoff_utc']} UTC (left: train, right: test)")
ax.grid(axis="x", visible=False)
save(fig, "org5_06_split.png")

fig, axes = plt.subplots(1, 2, figsize=(11, 4))
v = [e["duplicate_text_share"][l] * 100 for l in LABELS]
bars = axes[0].bar(LABELS, v, color=[COLOR[l] for l in LABELS], width=0.55)
for b, n in zip(bars, v):
    axes[0].annotate(f"{n:.0f}%", (b.get_x() + b.get_width() / 2, n), ha="center", va="bottom", fontsize=8, color=INK2,
                     xytext=(0, 2), textcoords="offset points")
axes[0].set_ylim(0, 105)
axes[0].set_ylabel("% rows whose exact text appears again")
axes[0].set_title("Exact duplicate message text")
axes[0].grid(axis="x", visible=False)
n_other = int(mal_txt.isin(other).sum())
v = [len(mal_txt) - n_other, n_other]
bars = axes[1].bar(["text unique to\nmalicious", "same text also\nlabelled otherwise"], v, color=[COLOR["malicious"], MUTED], width=0.55)
for b, n in zip(bars, v):
    axes[1].annotate(f"{n:,}", (b.get_x() + b.get_width() / 2, n), ha="center", va="bottom", fontsize=8, color=INK2,
                     xytext=(0, 2), textcoords="offset points")
axes[1].set_title(f"Malicious rows: {e['malicious_templates_digit_masked']} text templates")
axes[1].set_ylabel("malicious rows")
axes[1].grid(axis="x", visible=False)
save(fig, "org5_07_duplicates.png")

# ------------------------------------------------------------------------------------ evaluation (test window)
te = ds.loc[test].copy()
y3 = te["label_binary"].to_numpy()
ev = out["evaluation"]
MN = {"logreg": "Logistic Regression", "random_forest": "Random Forest"}
s1m = {m: joblib.load(MODELS_DIR / f"stage1_{m}.joblib") for m in MN}
s2m = {m: joblib.load(MODELS_DIR / f"stage2_{m}.joblib") for m in MN}
p1, p2 = {}, {}
y_alert = (te["label_binary"] != "benign").astype(int).to_numpy()
ev["stage1_benign_vs_alert"] = {}
for m, b in s1m.items():
    p1[m] = b["model"].predict_proba(te[b["columns"]])[:, 1]
    ev["stage1_benign_vs_alert"][m] = binary_report(y_alert, p1[m], b["threshold"], ("benign", "alert"))
    log("stage1", m, ev["stage1_benign_vs_alert"][m]["macro_f1"])

al = te[te["label_binary"] != "benign"].copy()
al["y"] = (al["label_binary"] == "malicious").astype(int)
ev["stage2_suspicious_vs_malicious"] = {}
for m, b in s2m.items():
    pa = b["model"].predict_proba(al[b["columns"]])[:, 1]
    rep = {"at_0.5": binary_report(al["y"], pa, 0.5, S2),
           "at_saved_threshold": binary_report(al["y"], pa, b["threshold"], S2),
           "feature_set": b["feature_set"]}
    pred = pa >= b["threshold"]
    mal = (al["y"] == 1).to_numpy()
    hit = pd.Series(pred[mal]).groupby(al.loc[mal, "incident"].to_numpy()).any()
    rep["incident_level"] = {"incidents": int(hit.size), "detected": int(hit.sum()), "recall": round(float(hit.mean()), 4)}
    ev["stage2_suspicious_vs_malicious"][m] = rep
    p2[m] = (al.index, pa)
    log("stage2", m, "PR-AUC", rep["at_0.5"]["pr_auc_positive"], "incidents", rep["incident_level"])

ev["three_class_hierarchical"] = {}
for m in MN:
    q2 = s2m[m]["model"].predict_proba(te[s2m[m]["columns"]])[:, 1]
    pred = np.where(p1[m] < s1m[m]["threshold"], "benign", np.where(q2 >= s2m[m]["threshold"], "malicious", "suspicious"))
    ev["three_class_hierarchical"][m] = multiclass_report(y3, pred, LABELS)
    log("3class", m, ev["three_class_hierarchical"][m]["macro_f1"])
ev["all_benign_accuracy"] = round(float((y3 == "benign").mean()), 4)

iso = joblib.load(MODELS_DIR / "iforest.joblib")
sc = -iso["model"].score_samples(al[iso["columns"]])
rep = binary_report(al["y"], sc, iso["threshold"], S2)
rep["flag_rate"] = round(float((sc >= iso["threshold"]).mean()), 4)
ev["isolation_forest_alerts"] = rep
log("iforest", rep["pr_auc_positive"], "flag rate", rep["flag_rate"])

# reference: models trained on ORG-0005 alone (already in stage2.json, split B; not deployed)
s2j = json.loads((METRICS_DIR / "stage2.json").read_text(encoding="utf-8"))
ev["reference_trained_on_org0005_only"] = {
    m: {"pr_auc": r["test_at_tuned_threshold"]["pr_auc_positive"], "roc_auc": r["test_at_tuned_threshold"]["roc_auc"],
        "malicious_precision": r["test_at_tuned_threshold"]["per_class"]["malicious"]["precision"],
        "malicious_recall": r["test_at_tuned_threshold"]["per_class"]["malicious"]["recall"],
        "incident_level": r["incident_level"]}
    for m, r in s2j["tuned"]["B_temporal_ORG-0005"].items()}
rel = json.loads((METRICS_DIR / "relations.json").read_text(encoding="utf-8"))
ev["relationship_mapper"] = {"source": "reports/metrics/relations.json (ORG-0005 block)",
                             "test": rel["results"][ORG]["test"], "weights": rel["weights"], "caveat": rel["caveat"]}

# ---- evaluation figures
fig, axes = plt.subplots(1, 2, figsize=(10, 4.2))
for ax, m in zip(axes, MN):
    cm = np.array(ev["stage2_suspicious_vs_malicious"][m]["at_saved_threshold"]["confusion_matrix"])
    ax.imshow(cm, cmap="Blues")
    ax.grid(False)
    for i in range(2):
        for j in range(2):
            ax.text(j, i, f"{cm[i, j]:,}", ha="center", va="center", fontsize=12,
                    color="#ffffff" if cm[i, j] > cm.max() * 0.55 else INK)
    ax.set_xticks([0, 1], ["suspicious", "malicious"])
    ax.set_yticks([0, 1], ["suspicious", "malicious"])
    ax.set_xlabel("predicted")
    ax.set_ylabel("actual (WitFoo label)")
    t = ev["stage2_suspicious_vs_malicious"][m]["at_saved_threshold"]["threshold"]
    ax.set_title(f"{MN[m]} (threshold {t:.2f})")
fig.suptitle("ORG-0005 test window: suspicious vs malicious", x=0.01, ha="left", fontsize=11, color=INK2)
save(fig, "org5_R1_stage2_confusion.png")

fig, ax = plt.subplots(figsize=(7.5, 4.4))
for m, col in zip(MN, ["#2a78d6", "#eb6834"]):
    idx, pa = p2[m]
    pr, rc, _ = precision_recall_curve(al.loc[idx, "y"], pa)
    ax.plot(rc, pr, lw=2, color=col, label=f"{MN[m]} (PR-AUC {ev['stage2_suspicious_vs_malicious'][m]['at_0.5']['pr_auc_positive']:.3f})")
base = float(al["y"].mean())
ax.axhline(base, color=MUTED, lw=1.5, ls="--", label=f"chance ({base:.3f})")
ax.set_xlabel("recall (share of malicious records found)")
ax.set_ylabel("precision (share of flags that are right)")
ax.set_xlim(0, 1)
ax.set_ylim(0, 1.02)
ax.set_title("ORG-0005: precision-recall curve")
ax.legend(loc="upper right")
save(fig, "org5_R2_pr_curve.png")

fig, axes = plt.subplots(1, 2, figsize=(11, 4.4))
for ax, m in zip(axes, MN):
    cm = np.array(ev["three_class_hierarchical"][m]["confusion_matrix"])
    ax.imshow(np.log10(cm + 1), cmap="Blues")
    ax.grid(False)
    for i in range(3):
        for j in range(3):
            ax.text(j, i, f"{cm[i, j]:,}", ha="center", va="center", fontsize=10,
                    color="#ffffff" if np.log10(cm[i, j] + 1) > np.log10(cm.max() + 1) * 0.6 else INK)
    ax.set_xticks(range(3), LABELS)
    ax.set_yticks(range(3), LABELS)
    ax.set_xlabel("predicted")
    ax.set_ylabel("actual")
    ax.set_title(f"{MN[m]} (macro-F1 {ev['three_class_hierarchical'][m]['macro_f1']:.3f})")
fig.suptitle("ORG-0005 test window: three classes (colour on log scale)", x=0.01, ha="left", fontsize=11, color=INK2)
save(fig, "org5_R3_three_class_confusion.png")

(METRICS_DIR / "org0005.json").write_text(json.dumps(out, indent=2, default=float), encoding="utf-8")
log("wrote metrics/org0005.json")

# ------------------------------------------------------------------------------------ summary markdown
L = e["train_labels"]
S = ev["stage2_suspicious_vs_malicious"]
md = f"""# ORG-0005 data summary

Generated by `scripts/org0005_analytics.py` on {time.strftime('%Y-%m-%d %H:%M')}. ORG-0005's logs are mostly
Cisco ASA firewall events. Its capture covers {e['time_span_hours']} hours. Rows before {out['cutoff_utc']} UTC are the
training window; later rows are the test window. Statistics below use the **training window** unless marked "test".

## Key findings

1. **Severe imbalance.** benign {L['benign']['rows']:,} ({L['benign']['pct']}%), suspicious {L['suspicious']['rows']:,}
   ({L['suspicious']['pct']}%), malicious {L['malicious']['rows']:,} ({L['malicious']['pct']}%).
2. **Alerts come from one event type.** {e['alert_rows_top_message_type']['pct_of_alerts']}% of alert rows are
   `{e['alert_rows_top_message_type']['type']}`; only {e['message_types_with_alerts']} of {e['message_types_distinct']} event types
   have any alert rows.
3. **Malicious activity is bursty.** {e['malicious_peak_hour_utc']['pct_of_malicious']}% of malicious rows fall in one hour
   ({e['malicious_peak_hour_utc']['hour']:02d}:00 UTC).
4. **Heavy duplication.** {e['duplicate_text_share']['malicious'] * 100:.1f}% of malicious rows repeat an exact text; malicious rows
   form {e['malicious_templates_digit_masked']} digit-masked templates; {e['malicious_rows_text_also_other_label_pct']}% share their exact
   text with a row of another label. The text alone cannot separate the classes.
5. **Many small incidents.** {e['incidents']['train']} incidents in training, {e['incidents']['test']} in test.
   {e['train_malicious_dropped_crossing_incidents']} training rows belong to incidents that continue into the test window
   and are dropped from training.

## Split sizes

| Window | Benign | Suspicious | Malicious |
|---|---|---|---|
| train | {e['split_sizes']['train']['benign']:,} | {e['split_sizes']['train']['suspicious']:,} | {e['split_sizes']['train']['malicious']:,} |
| test | {e['split_sizes']['test']['benign']:,} | {e['split_sizes']['test']['suspicious']:,} | {e['split_sizes']['test']['malicious']:,} |

## Model results on ORG-0005 (test window)

The deployed models were trained on the training windows of ORG-0004 and ORG-0005 together and are
scored here on ORG-0005's test rows with their saved thresholds.

| Model | PR-AUC | chance | ROC-AUC | precision | recall | incidents found |
|---|---|---|---|---|---|---|
""" + "".join(
    f"| {MN[m]} | {S[m]['at_0.5']['pr_auc_positive']:.3f} | {S[m]['at_0.5']['positive_rate_baseline']:.3f} | "
    f"{S[m]['at_0.5']['roc_auc']:.3f} | {S[m]['at_saved_threshold']['per_class']['malicious']['precision']:.3f} | "
    f"{S[m]['at_saved_threshold']['per_class']['malicious']['recall']:.3f} | "
    f"{S[m]['incident_level']['detected']} / {S[m]['incident_level']['incidents']} |\n" for m in MN) + f"""
## Caveats

- Labels are WitFoo's automated triage; no malicious record is analyst-confirmed.
- The capture is a downsample and ORG-0005 covers under one day, so each window is one burst pattern.
- Benign vs alert is fixed by product and event type; the learning task is suspicious vs malicious.
"""
(ROOT / "reports" / "org0005_summary.md").write_text(md, encoding="utf-8")
log("wrote org0005_summary.md; done")
