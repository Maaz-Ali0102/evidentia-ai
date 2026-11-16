"""Blind test of the whole app on ORG-0005 records it never trained on.

  build : writes unlabelled evidence files to data/blind_test/ and a hidden answer key
  score : reads the app's predictions for an uploaded case (through the API) and
          compares them with the answer key

The evidence files carry no label column. Only the answer key (never uploaded) knows
which record is benign, suspicious or malicious.

Records come from ORG-0005's test window (after 2024-07-27 00:00 UTC), so no model saw
them in training. Three files test three situations:

  A  blind_mixed_900.csv          300 benign + 300 suspicious + 300 malicious, scattered
                                   over the whole test window, with structured fields.
  B  blind_mixed_900.log          the same 900 records as raw log lines only; the app's
                                   parser must recover the fields itself.
  C  firewall_stream_0100_0300.csv a real 2-hour firewall stream (01:00-03:00 UTC) with 150
                                   benign records mixed in; 150 benign, 150 suspicious and
                                   150 malicious records from 02:00-03:00 are the hidden
                                   targets. The first hour gives the models their normal
                                   history (context), as in a real log.

The benign set is deliberately hard: it includes all 61 benign records written in Cisco ASA
firewall format (the same format as every alert), and the rest is spread over many event types.

Usage:
  .venv/Scripts/python scripts/blind_test.py build
  .venv/Scripts/python scripts/blind_test.py score <case_id> [--url http://127.0.0.1:8000]
"""
from __future__ import annotations

import json
import sys
import urllib.request
from pathlib import Path

import duckdb
import numpy as np
import pandas as pd

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from evidentia.ml.config import CUTOFFS, LABELS, SIGNALS_PARQUET  # noqa: E402

OUT = ROOT / "data" / "blind_test"
KEY = OUT / "KEY_DO_NOT_UPLOAD" / "answer_key_maaz.csv"
N = 300
SEED = 20261113
CSV_COLS = ["timestamp", "message", "message_type", "action", "protocol", "severity",
            "src_ip", "dst_ip", "src_port", "dst_port"]
H = 3600


def load_test_window() -> pd.DataFrame:
    con = duckdb.connect()
    df = con.execute(f"""
        SELECT artifact_id, timestamp, message_sanitized AS message, message_type, action, protocol, severity,
               src_ip, dst_ip, src_port, dst_port, product_name, label_binary
        FROM '{SIGNALS_PARQUET.as_posix()}' WHERE org_id = 'ORG-0005' AND timestamp >= ?""",
                     [CUTOFFS["ORG-0005"]]).df()
    df["message"] = df["message"].fillna("").str.replace(r"[\r\n]+", " ", regex=True).str.strip()
    return df[df["message"] != ""].reset_index(drop=True)


def pick_benign(b: pd.DataFrame, n: int, rng) -> pd.DataFrame:
    """All ASA-format benign rows first (hardest), then a round-robin over event types."""
    asa = b[b["message"].str.contains("%ASA-", regex=False)]
    rest = b.drop(asa.index).sample(frac=1, random_state=rng.integers(1e9))
    rest = rest.assign(_k=rest.groupby(rest["message_type"].fillna("none")).cumcount()).sort_values("_k", kind="stable")
    return pd.concat([asa.head(n), rest.head(n - min(n, len(asa)))]).drop(columns="_k", errors="ignore")


def tag_hard(rows: pd.DataFrame, df: pd.DataFrame) -> pd.Series:
    """'asa_format_benign' for benign rows in firewall format; 'shared_template' for alert rows whose
    digit-masked text also occurs under the other alert label (text alone cannot decide them)."""
    mask = lambda s: s.str.replace(r"\d+", "0", regex=True)  # noqa: E731
    al = df[df["label_binary"] != "benign"]
    tm = mask(al["message"])
    both = set(tm[al["label_binary"] == "malicious"]) & set(tm[al["label_binary"] == "suspicious"])
    t = mask(rows["message"])
    out = pd.Series("", index=rows.index)
    out[(rows["label_binary"] == "benign") & rows["message"].str.contains("%ASA-", regex=False)] = "asa_format_benign"
    out[(rows["label_binary"] != "benign") & t.isin(both)] = "shared_template"
    return out


def build() -> None:
    OUT.mkdir(parents=True, exist_ok=True)
    rng = np.random.default_rng(SEED)
    df = load_test_window()
    print("test-window rows", len(df), df["label_binary"].value_counts().to_dict())

    # --- A/B: scattered, balanced
    parts = [pick_benign(df[df["label_binary"] == "benign"], N, rng)]
    for lab in ("suspicious", "malicious"):
        parts.append(df[df["label_binary"] == lab].sample(N, random_state=int(rng.integers(1e9))))
    ab = pd.concat(parts).sort_values("timestamp", kind="stable").reset_index(drop=True)
    ab["hard_case"] = tag_hard(ab, df)
    ab[CSV_COLS].to_csv(OUT / "blind_mixed_900.csv", index=False)
    (OUT / "blind_mixed_900.log").write_text("\n".join(ab["message"]) + "\n", encoding="utf-8")
    key = [ab.assign(file="blind_mixed_900.csv", source_row=np.arange(1, len(ab) + 1), scored=True),
           ab.assign(file="blind_mixed_900.log", source_row=np.arange(1, len(ab) + 1), scored=True)]

    # --- C: real firewall stream with a balanced hidden target set
    t0 = CUTOFFS["ORG-0005"] + 1 * H
    win = df[(df["timestamp"] >= t0) & (df["timestamp"] < t0 + 2 * H)]
    fw = win[win["product_name"] == "ASA Firewall"]
    target_hour = lambda d: d[d["timestamp"] >= t0 + H]  # noqa: E731
    k = 150
    mal = target_hour(fw[fw["label_binary"] == "malicious"]).sample(k, random_state=int(rng.integers(1e9)))
    sus = target_hour(fw[fw["label_binary"] == "suspicious"]).sample(k, random_state=int(rng.integers(1e9)))
    ben = pick_benign(target_hour(win[win["label_binary"] == "benign"]), k, rng)
    stream = pd.concat([fw, ben[~ben["artifact_id"].isin(fw["artifact_id"])]]).sort_values("timestamp", kind="stable")
    stream = stream.reset_index(drop=True)
    targets = set(mal["artifact_id"]) | set(sus["artifact_id"]) | set(ben["artifact_id"])
    stream["scored"] = stream["artifact_id"].isin(targets)
    stream["hard_case"] = tag_hard(stream, df)
    stream[CSV_COLS].to_csv(OUT / "firewall_stream_0100_0300.csv", index=False)
    key.append(stream.assign(file="firewall_stream_0100_0300.csv", source_row=np.arange(1, len(stream) + 1)))

    k_df = pd.concat(key)[["file", "source_row", "scored", "label_binary", "hard_case", "artifact_id", "message"]]
    k_df.rename(columns={"label_binary": "true_label"}).to_csv(KEY, index=False)
    for f, g in k_df.groupby("file"):
        print(f, "rows", len(g), "scored", g.loc[g["scored"], "label_binary"].value_counts().to_dict(),
              "hard", g.loc[g["scored"], "hard_case"].value_counts().to_dict())


def get(url: str):
    with urllib.request.urlopen(url) as r:
        return json.loads(r.read())


def report(y, p, labels) -> dict:
    from sklearn.metrics import confusion_matrix, f1_score, precision_recall_fscore_support
    pr, rc, f1, s = precision_recall_fscore_support(y, p, labels=labels, zero_division=0)
    return {"n": len(y), "accuracy": round(float((np.asarray(y) == np.asarray(p)).mean()), 4),
            "macro_f1_over_3_classes": round(float(f1_score(y, p, labels=LABELS, average="macro", zero_division=0)), 4),
            "per_class": {l: {"precision": round(float(pr[i]), 3), "recall": round(float(rc[i]), 3),
                              "f1": round(float(f1[i]), 3)} for i, l in enumerate(labels)},
            "confusion_rows_true_cols_pred": {"labels": labels,
                                              "matrix": confusion_matrix(y, p, labels=labels).tolist()}}


def score(case_id: str, url: str) -> None:
    key = pd.read_csv(KEY, keep_default_na=False)
    files = {f["name"]: f for f in get(f"{url}/api/cases/{case_id}/files")}
    out = {"case_id": case_id, "files": {}}
    for fname, g in key.groupby("file"):
        f = files.get(fname)
        if not f or f["status"] != "ready":
            print("skip", fname, f and f["status"])
            continue
        rows, off = [], 0
        while True:
            page = get(f"{url}/api/cases/{case_id}/events?file_id={f['file_id']}&sort=row&limit=500&offset={off}")
            rows += page["rows"]
            off += 500
            if off >= page["total"]:
                break
        ev = pd.DataFrame(rows)
        m = g.merge(ev, on="source_row", how="left", suffixes=("", "_app"))
        mism = int((m["message"].str.strip() != m["message_app"].fillna("").str.strip()).sum())
        s = m[m["scored"].astype(str) == "True"]
        res = {"events_in_file": int(len(ev)), "scored_targets": int(len(s)), "row_text_mismatches": mism,
               "true_counts": s["true_label"].value_counts().to_dict()}
        for mcol, mname in [("lr_class", "logistic_regression"), ("rf_class", "random_forest")]:
            # As the app shows it: a record the applicability gate refuses is "not scored".
            app = (s["applicable"] == 1) & s[mcol].isin(LABELS)
            pred = s[mcol].where(app, "not scored").astype(str)
            r = report(s["true_label"], pred, LABELS + ["not scored"])
            r["not_scored"] = int((~app).sum())
            r["not_scored_by_true_label"] = s.loc[~app, "true_label"].value_counts().to_dict()
            # Ignoring the gate: the class the model would give anyway.
            r["ignoring_gate"] = report(s["true_label"], s[mcol].astype(str), LABELS)
            r["hard_cases"] = {h: {"n": int(len(hh)), "correct": int((hh["true_label"] == pred[hh.index]).sum())}
                               for h, hh in s[s["hard_case"] != ""].groupby("hard_case")}
            res[mname] = r
        res["anomaly_flag_rate_by_true_label"] = {l: round(float(s.loc[s["true_label"] == l, "an_flag"].fillna(0).mean()), 4)
                                                  for l in LABELS} if "an_flag" in s else "not returned by the API"
        out["files"][fname] = res
        print(fname, json.dumps({k: res[k] for k in ("events_in_file", "scored_targets", "row_text_mismatches")}))
        for mn in ("logistic_regression", "random_forest"):
            r = res[mn]
            print(f"  {mn}: accuracy {r['accuracy']} macro-F1 {r['macro_f1_over_3_classes']} not scored {r['not_scored']} hard {r['hard_cases']}")
            print("   ", r["confusion_rows_true_cols_pred"]["matrix"])
    (OUT / "blind_test_results.json").write_text(json.dumps(out, indent=2), encoding="utf-8")
    print("wrote", OUT / "blind_test_results.json")


if __name__ == "__main__":
    if sys.argv[1:2] == ["build"]:
        build()
    elif sys.argv[1:2] == ["score"]:
        u = sys.argv[sys.argv.index("--url") + 1] if "--url" in sys.argv else "http://127.0.0.1:8000"
        score(sys.argv[2], u)
    else:
        print(__doc__)
