# HCare Access Monitor

Finds suspicious access to patient records and explains it to the person who has to decide what to do.

Hospitals log every record that staff open, but nobody can read millions of log lines. This system compares each
person's activity with their own normal pattern, raises ranked alerts in plain language, and records the reviewer's
decision.

> Staff and patients are fictional, and response actions are only suggested, never carried out.

![An account takeover alert, showing why it was flagged, what happened, and the reviewer's decision form](screenshots/alert.png)

<details>
<summary>The alerts list</summary>

![Alerts ranked by risk score](screenshots/alerts.png)

</details>

## What it detects

| Threat | Example |
|---|---|
| Account takeover | A doctor's account signs in at 2:37 am from an unknown device in another city |
| Insider misuse | A nurse who opens about 25 records a day opens 850 |
| Unusual patient access | A doctor browses patients assigned to other departments |
| Slow data leak | An admin downloads a little more than usual every day for a month |

## Results

**CERT Insider Threat dataset r4.2** (Carnegie Mellon University; 994 people, 298,704 person-days). Every person is
scored by a model that never saw them in training.

| Method | Insider accounts caught | Flagged days that were correct | ROC-AUC |
|---|---|---|---|
| Gradient boosting (used) | **67 of 72** | 43% | 0.990 |
| Isolation Forest | 13 of 72 | 2% | 0.958 |
| Simple rule | 7 of 72 | 1% | 0.920 |

It also flagged 89 of 922 innocent people at least once, so it only supports an alert and never raises one alone.
With shuffled labels it falls to chance (0.49), and other random splits give 67 to 69 of 72.

**Full system on simulated hospital staff** (400 normal months, 480 attacks, staff not used in training or tuning):
3 false alarms in 400 normal months. All clear and blatant attacks were detected. Subtle ones: account takeover 40 of
40, slow leak 33, insider misuse 32, unusual patient access 9.

**Limits**
- CERT is synthetic and describes office workers. No labelled hospital access logs are public.
- The simulated results show that the system works as designed, not how it would do in a real hospital.
- The CERT model relies on USB activity: without it, it catches 29 of 72. The app uses it only when logs contain USB events.
- Subtle browsing of other patients' records is mostly missed.
- There is no login on the API yet, so do not expose it beyond your own machine.

## Run it

Needs Python 3.11+ and Node 18+.

```bash
pip install -e ".[dev]"
python main.py                 # backend on http://localhost:8000

cd frontend                    # in a second terminal
npm install
npm run dev                    # open http://localhost:3000
```

Open **Try an example** and run one. The trained models are in `config/`, so no dataset is needed.

## Tests

```bash
python -m pytest tests/test_detection.py     # labels, scores, false alarms, review workflow
python tests/test_all_agents.py              # each detector and engine
```

## Retrain and re-measure

```bash
python scripts/download_cert.py        # about 120 MB of the 4.8 GB archive
python scripts/train_model.py          # USB model, cross-validated on CERT
python scripts/evaluate_hospital.py    # hospital model and full-system test
```

## How it works

```
events -> compare with own baseline -> ML scores (advisory)
       -> four rule-based detectors, one day at a time
       -> primary threat -> risk score 0-100 -> suggested steps -> alert -> human decision
```

- Detectors need at least two signals on the same day. The slow-leak detector looks across the whole month.
- Weights are in `config/risk_weights.yaml`. Each alert shows how its score was built.
- An OpenAI key (`OPENAI_API_KEY`, `pip install -e ".[llm]"`) adds AI-written summaries. The LLM never affects detection.
- To add a threat, subclass `BaseSecurityAgent`, implement `analyze()`, and register it.

## Data credit

Lindauer, B. (2020). *Insider Threat Test Dataset*. Carnegie Mellon University.
https://doi.org/10.1184/R1/12841247.v1 (CC BY 4.0)
