# Blind test: ORG-0005 logs the app never saw

**Run:**

```bash
.venv/Scripts/python scripts/blind_test.py build
.venv/Scripts/python scripts/blind_test.py score blind-test-org-0005-labels-hidde-8589b9
```

The files were uploaded through the app's normal upload API into the case *"Blind test: ORG-0005 (labels hidden)"*.

**Where the numbers come from:** `data/blind_test/blind_test_results.json`. The predictions are read back from the app's events API and compared with `data/blind_test/KEY_DO_NOT_UPLOAD/answer_key_maaz.csv`. The answer key never enters the app.

## What was tested

- **Source:** every record comes from ORG-0005's **test window** (after 2024-07-27 00:00 UTC), so no model trained on it.
- **No labels:** the uploaded files have no label column.
- **Balance:** the true mix is 1/3 benign, 1/3 suspicious, 1/3 malicious. Only the answer key knows this.
- **Hard benign records:** the 300 benign records include all 61 benign records written in Cisco ASA firewall format, the same format as every alert. The other 239 are spread over many event types (VMware, Java errors, DNS, Windows and more).
- **Hard alert records:** 596 of the 600 alert records share their text template (digits masked) with records of the other alert label. So the message text alone cannot tell suspicious from malicious.

| File | What it tests | Records | Scored (benign / suspicious / malicious) |
|---|---|---|---|
| A `blind_mixed_900.csv` | Scattered records with structured fields | 900 | 300 / 300 / 300 |
| B `blind_mixed_900.log` | The same 900 records as raw log lines; the app's parser must find the fields | 900 | 300 / 300 / 300 |
| C `firewall_stream_0100_0300.csv` | A real 2-hour firewall stream; hidden targets in the second hour | 17,807 | 150 / 150 / 150 |

## Results

The app shows a record that its applicability gate refuses as "not scored". Here, such a record counts as wrong.

| File | Model | Accuracy | Macro-F1 | Benign recall | Suspicious recall | Malicious recall | Malicious precision* | Not scored |
|---|---|---|---|---|---|---|---|---|
| A CSV | Logistic Regression | 0.763 | 0.791 | 0.770 | 0.940 | 0.580 | 0.906 | 69 |
| A CSV | Random Forest | **0.822** | **0.855** | 0.770 | 0.933 | 0.763 | 0.920 | 69 |
| B raw lines | Logistic Regression | 0.733 | 0.776 | 0.653 | 0.940 | 0.607 | 0.910 | 107 |
| B raw lines | Random Forest | **0.787** | **0.833** | 0.653 | 0.930 | 0.777 | 0.917 | 107 |
| C stream | Logistic Regression | **0.951** | **0.959** | 0.953 | 0.973 | 0.927 | 0.972 | 7 |
| C stream | Random Forest | 0.938 | 0.945 | 0.953 | 0.980 | 0.880 | 0.978 | 7 |

Confusion matrices (rows = true benign / suspicious / malicious; columns = predicted benign / suspicious / malicious / not scored):

- **A, Random Forest:** `[[231,0,0,69], [0,280,20,0], [0,71,229,0]]`
- **B, Random Forest:** `[[196,0,0,104], [0,279,21,0], [0,64,233,3]]`
- **C, Logistic Regression:** `[[143,0,0,7], [0,146,4,0], [0,11,139,0]]`

If the gate is ignored and the model's class is always used, no benign record is ever called an alert, and no alert is called benign, in any file. Accuracy then becomes: A 0.840 (LR) / 0.899 (RF), B 0.849 / 0.902, C 0.967 / 0.953.

**Isolation Forest flag rate:** at most 1.7% of records of any class in any file. It is a separate signal and does not label records.

## What this means

1. **Benign vs alert is never confused** (0 errors in 2,250 scored records). This is expected: the label is fixed by the log product and event type, so this is routing, not detection.
2. **Some benign records are "not scored" instead of being labelled.**
   - This happens to 69 of 300 in file A and 104 of 300 in file B.
   - These are non-firewall logs, such as Java stack traces and Windows JSON. The gate says "this does not look like the logs I was trained on" instead of guessing.
   - All 61 benign ASA-format records are refused this way: they are a different ASA message (`%ASA-4-710003`) than the training alerts.
   - When the file is raw lines (B), the parser cannot recover `message_type` for non-firewall lines, so more records are refused.
3. **History matters for suspicious vs malicious.**
   - On scattered records (A, B), the Random Forest finds about 76–78% of malicious records.
   - Inside a real stream (C), the models find 88–93%.
   - The behaviour features count what the same IPs did earlier *in the same file*. Scattered records have almost no history; a real log does.
4. **Raw lines vs structured CSV:** the scores are almost the same for alerts. The Cisco ASA parser recovers the fields from the text.

## Read these numbers carefully

- **\*Precision depends on the mix.** In this test a third of the records are malicious. In ORG-0005's real traffic, only about 2% of alerts are malicious. With the same false-alarm rate (about 1–7% of suspicious records flagged), real precision is much lower: about 0.35 on the full test window (`reports/metrics/org0005.json`). **Recall is the number that carries over to real traffic; precision and accuracy do not.**
- **Small and narrow sample:**
  - Labels are WitFoo's automated triage, not analyst-confirmed.
  - File C covers one hour of targets (02:00–03:00 UTC).
  - ORG-0005's whole test window is under 6 hours.
- **The test window has been scored before.** The models were already evaluated on it, and nothing here was used to change a model or a threshold.
