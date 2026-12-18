# Clients and routines (opt-in)

Off by default. Nothing runs for a client until someone enables it.

- **UI:** the *Clients and Routines* page. Create a client (seeds, presets,
  authorization reference), then flip *Enabled*. Enabling is refused without an
  authorization reference; `routine.py` checks it again before every run.
- **Monitoring (optional):** remembers hashed source links and reports only new
  ones on later runs. The first run is the baseline. Links are never stored.
- **Verdicts:** `findings`, `no_findings`, or `inconclusive`. A run with low
  engine coverage or a failed step is `inconclusive`, never "clean".
- **Recurring runs:** Robin has no scheduler. Call the CLI from cron or Task
  Scheduler: `python -m routine --client <id> --model <model>`. It prints counts
  only and exits 2 when the client is disabled or unauthorized.
- **Data:** `clients.json` (0600) and `audit.log` sit in the investigations
  directory. The audit log holds ids and counts, never seeds, titles or links.
- **Depth:** routines use 100 results per search. The default of 50 can cut the
  ranking before the filter runs; set `ROBIN_DEFAULT_MAX_RESULTS=100`.
