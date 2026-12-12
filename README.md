# FIN Watcher 3.0 — TCP Lifecycle Observatory

Read-only Linux TCP socket state observation using procfs. Python 3.10+, standard library only. GPLv3.

## Usage

```bash
python3 main.py --once --diagnostics
python3 main.py --watch 2 --dashboard --stats
python3 main.py --watch-fin --show-state-history --show-fin-details
python3 main.py --state CLOSE_WAIT --diagnostics --show-durations
python3 main.py --kernel-stats --watch 5
python3 main.py --watch 2 --format jsonl --cycles 10 > report.jsonl
python3 main.py --once --format json
python3 main.py --eco --dashboard
python3 -m unittest -v
```

Use `--help` for all options. Reverse DNS is opt-in and uses getent; only one worker-sized batch of new addresses is attempted per cycle. Process attribution is best effort and permission dependent. Archives contain sensitive endpoint information; use a trusted private directory and one writer per archive. Archive size accepts up to 1 GiB. Eco mode enforces a minimum five-second polling interval.

## Measurement semantics

Initial inventory is excluded from churn rates; rates are unavailable until a complete observation interval exists. Incomplete samples reset the rate window. Lifecycle counts are observations, not packet events. Socket identity remains tuple plus inode; inode changes can split a lifecycle. Kernel statistics are namespace-wide, not filtered socket statistics. Kernel rates suppress counter decreases and first samples. Diagnostic churn is global even when socket filters are applied. Polling can miss short-lived states. No packet capture or network configuration changes occur. JSON is single-cycle only; use JSONL for continuous output.

## Limitations

No multi-owner attribution, inode-zero correlation, CSV or Prometheus export yet. DNS subprocess timeout is best effort, not a hard cycle deadline. Long-running operation and named network namespaces have not been validated. Dashboard history shows active socket counts.
