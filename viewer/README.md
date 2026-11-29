# WhisperWire experiment report

The old `whisperwire-sketch viewer` command belonged to the retired sketch
implementation. The current experiment harness writes aggregate JSON/CSV
reports with:

```bash
PYTHONPATH=whisperwire .venv/bin/python -m rig.run summarize \
  --results results --out results/summary.json
```

Generate a self-contained HTML report from that summary with:

```bash
PYTHONPATH=whisperwire .venv/bin/python viewer/make_demo.py \
  --summary results/summary.json --out viewer/demo.html
```

The report escapes all values before placing them in HTML. Treat logs and
transcripts as attacker-influenced data; do not render them as trusted markup.
