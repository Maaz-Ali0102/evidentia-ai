import { useEffect, useState } from "react";
import { api } from "../api";
import { Markdown } from "../components/Markdown";
import { Spinner } from "../components/ui";

const FIGS: [string, string][] = [
  ["org5_01_class_distribution.png", "Malicious is under 1% of training records"],
  ["org5_02_hourly.png", "Malicious activity comes in bursts"],
  ["org5_03_message_types.png", "Almost all alerts are one event type"],
  ["org5_04_missing_values.png", "Missing fields differ by class"],
  ["org5_05_message_length.png", "Message length by class"],
  ["org5_06_split.png", "Training and test windows"],
  ["org5_07_duplicates.png", "Repeated texts and conflicting labels"],
];

export function Dataset() {
  const [md, setMd] = useState<string | null>(null);
  useEffect(() => { api.edaSummary().then((r) => setMd(r.markdown)).catch(() => setMd("")); }, []);
  return (
    <section className="page wrap enter grid" style={{ gap: 20 }}>
      <div className="page-head">
        <div>
          <span className="eyebrow">Under the hood</span>
          <h1>ORG-0005 data</h1>
          <p>Evidentia is set up for one organisation: ORG-0005 of WitFoo Precinct6 (Hugging Face, v2.1.0), 576,817 security-log records, mostly Cisco ASA firewall events.
            Every statistic below uses ORG-0005's training window only.</p>
        </div>
      </div>
      <div className="figure-grid">
        {FIGS.map(([f, t]) => (
          <figure key={f} className="figure" style={{ margin: 0 }}>
            <img src={`/api/figures/${f}`} alt={t} loading="lazy" />
            <figcaption className="figure-title">{t}</figcaption>
          </figure>
        ))}
      </div>
      <section className="panel"><div className="panel-body md">{md == null ? <Spinner /> : <Markdown text={md} />}</div></section>
    </section>
  );
}
