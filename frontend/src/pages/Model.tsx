import { useEffect, useState } from "react";
import { api } from "../api";
import { ErrorNote, Spinner } from "../components/ui";

const MN: Record<string, string> = { logreg: "Logistic Regression", random_forest: "Random Forest" };
const f = (v: number | null | undefined, d = 3) => (v == null ? "–" : v.toFixed(d));

export function Model() {
  const [m, setM] = useState<Record<string, any> | null>(null);
  const [err, setErr] = useState<unknown>(null);
  useEffect(() => { api.metric("org0005").then(setM).catch(setErr); }, []);
  if (err) return <div className="page"><ErrorNote error={err} /></div>;
  if (!m) return <Spinner />;
  const ev = m.evaluation;
  const s2 = ev.stage2_suspicious_vs_malicious;
  const iso = ev.isolation_forest_alerts;
  const rel = ev.relationship_mapper;
  return (
    <section className="page wrap enter grid" style={{ gap: 20 }}>
      <div className="page-head">
        <div>
          <span className="eyebrow">Under the hood</span>
          <h1>Model evaluation on ORG-0005</h1>
          <p>The deployed models were trained on the training windows of two organisations (ORG-0004 and ORG-0005) and are evaluated here on ORG-0005's
            later test window ({ev.three_class_hierarchical.logreg.n.toLocaleString()} records after {m.cutoff_utc} UTC), with incidents they never saw.
            Numbers are read live from <code>reports/metrics/org0005.json</code>. Labels reproduce WitFoo's automated triage, not analyst-verified ground truth.</p>
        </div>
      </div>

      <section className="panel">
        <div className="panel-head"><div><h2>Suspicious vs malicious</h2><p>The task that needs learning. Chance PR-AUC equals the share of malicious records among ORG-0005's test alerts.</p></div></div>
        <div className="table-wrap"><table>
          <thead><tr><th>Model</th><th>Features</th><th className="num">PR-AUC</th><th className="num">chance</th><th className="num">ROC-AUC</th><th className="num">threshold</th><th className="num">precision</th><th className="num">recall</th><th className="num">F1</th><th className="num">incidents found</th></tr></thead>
          <tbody>{Object.entries(s2).map(([mn, r]: [string, any]) => {
            const a = r["at_0.5"], t = r.at_saved_threshold, mal = t.per_class.malicious;
            return (<tr key={mn}><td>{MN[mn]}</td><td>{r.feature_set}</td>
              <td className="num"><b>{f(a.pr_auc_positive)}</b></td><td className="num muted">{f(a.positive_rate_baseline)}</td><td className="num">{f(a.roc_auc)}</td>
              <td className="num">{f(t.threshold, 2)}</td><td className="num">{f(mal.precision, 2)}</td><td className="num">{f(mal.recall, 2)}</td><td className="num">{f(mal.f1, 2)}</td>
              <td className="num">{r.incident_level.detected} / {r.incident_level.incidents}</td></tr>);
          })}</tbody>
        </table></div>
        <div className="panel-body figure-grid">
          <figure className="figure" style={{ margin: 0 }}><img src="/api/figures/org5_R1_stage2_confusion.png" alt="Confusion matrices for suspicious vs malicious on ORG-0005" /><figcaption className="figure-title">Where the errors fall</figcaption></figure>
          <figure className="figure" style={{ margin: 0 }}><img src="/api/figures/org5_R2_pr_curve.png" alt="Precision-recall curves on ORG-0005" /><figcaption className="figure-title">Precision against recall, with the chance line</figcaption></figure>
        </div>
      </section>

      <div className="grid cols-even">
        <section className="panel">
          <div className="panel-head"><div><h2>Three classes</h2><p>Accuracy is not informative here; macro-F1 weighs the rare class equally.</p></div></div>
          <div className="table-wrap"><table>
            <thead><tr><th>Model</th><th className="num">macro-F1</th><th className="num">malicious F1</th><th className="num">accuracy</th></tr></thead>
            <tbody>{Object.entries(ev.three_class_hierarchical).map(([mn, r]: [string, any]) => (
              <tr key={mn}><td>{MN[mn]}</td><td className="num"><b>{f(r.macro_f1)}</b></td><td className="num">{f(r.per_class.malicious.f1)}</td><td className="num muted">{f(r.accuracy)}</td></tr>))}
            </tbody>
          </table></div>
          <p className="small muted panel-body">Predicting "benign" for everything scores {(ev.all_benign_accuracy * 100).toFixed(1)}% accuracy on this test window.</p>
          <div className="panel-body"><figure className="figure" style={{ margin: 0 }}><img src="/api/figures/org5_R3_three_class_confusion.png" alt="Three-class confusion matrices on ORG-0005" /></figure></div>
        </section>
        <section className="panel">
          <div className="panel-head"><div><h2>Why benign vs alert is perfect</h2><p>Stage 1 routes records; it does not detect threats.</p></div></div>
          <div className="panel-body">
            <p>On ORG-0005's test window the routers reach macro-F1 <b>{f(ev.stage1_benign_vs_alert.logreg.macro_f1)}</b> (Logistic Regression) and <b>{f(ev.stage1_benign_vs_alert.random_forest.macro_f1)}</b> (Random Forest).
              This is not a detection result: in WitFoo's data the benign/alert label is fixed by the product and event type, so a lookup table does as well.
              That is why the benign row and column of the three-class matrix hold zeros. The learning claim rests on suspicious vs malicious.</p>
          </div>
        </section>
      </div>

      <section className="panel">
        <div className="panel-head"><div><h2>Anomaly detector</h2><p>Isolation Forest fitted on alert traffic without labels; shown next to the classifiers, never merged into them.</p></div></div>
        <div className="table-wrap"><table>
          <thead><tr><th>Records</th><th className="num">PR-AUC</th><th className="num">chance</th><th className="num">ROC-AUC</th><th className="num">flag rate</th></tr></thead>
          <tbody><tr><td>ORG-0005 test alerts ({iso.n.toLocaleString()})</td><td className="num"><b>{f(iso.pr_auc_positive)}</b></td><td className="num muted">{f(iso.positive_rate_baseline)}</td>
            <td className="num">{f(iso.roc_auc)}</td><td className="num">{(iso.flag_rate * 100).toFixed(2)}%</td></tr></tbody>
        </table></div>
      </section>

      {rel && (
        <section className="panel">
          <div className="panel-head"><div><h2>Relationship mapper</h2>
            <p>Ground truth: two alert records belong to the same WitFoo incident. Queries are malicious records of ORG-0005's test window; MRR = how high the first true link ranks.</p></div></div>
          <div className="table-wrap"><table>
            <thead><tr><th>Scorer</th><th className="num">MRR</th><th className="num">P@5</th><th className="num">recall@10</th></tr></thead>
            <tbody>{["temporal_only", "entity_only", "semantic_only", "equal_average", "combined_learned"].map((s) => (
              <tr key={s}><td>{s.replace(/_/g, " ")}{s === "combined_learned" ? " (used)" : ""}</td>
                <td className="num"><b>{f(rel.test[s].mrr)}</b></td><td className="num">{f(rel.test[s].p_at_5)}</td><td className="num">{f(rel.test[s].recall_at_10)}</td></tr>))}
            </tbody>
          </table></div>
          <p className="small muted panel-body">
            The non-negative mix chosen on the training window is {rel.weights.mix?.map((v: number, i: number) => `${["time", "shared indicators", "content"][i]} ${v}`).join(", ")}: inside WitFoo incidents, closeness in time ranks links best.
            {" "}{rel.caveat} In a case, time alone never creates a link: a link also needs a shared indicator or similar content.
          </p>
        </section>
      )}
    </section>
  );
}
