# Did the write happen?

This small, offline example checks a specific claim: a host said it created an object, but did the expected bytes actually appear? You own the host, the expected bytes and the local working folder. The reader samples two named slots, independently of the return value. This is an experimental sidecar, not an installed Harness command or a model evaluation.

## Ten-minute check

You need Python 3.11+ with its standard library. The included hosts need no account, installer, server or internet. Keep all the example files together. Open a terminal in a fresh, trusted, writable folder outside the example directory. In the commands below, replace `PATH/observe.py` with the full path of the script, in quotes. Keep the same working folder for all steps. No output is written beside the script unless that is your working folder.

1. Inspect costs and scope without running anything.

```text
python -I -B -X utf8 "PATH/observe.py" doctor
python -I -B -X utf8 "PATH/observe.py" plan
```

2. Compare two actual synthetic host revisions. Enter the lines separately. The first deliberately exits **2**; that is the failed example, not a setup failure.

```text
python -I -B -X utf8 "PATH/observe.py" run report-old before
python -I -B -X utf8 "PATH/observe.py" run report after
python -I -B -X utf8 "PATH/observe.py" verify after
python -I -B -X utf8 "PATH/observe.py" compare before after
```

Both return `created`. Look yourself: `before/slots/report.txt` is missing, while `after/slots/report.txt` contains one synthetic line. Read `after/report.html` in a browser or `after/summary.json` in a text editor. The observer records `no_delta` before and `effect_observed` after. Check `verdict` and `status` in each summary. Each host was called once. Comparison validates both reports first; exit 0 from comparison means the records were comparable, not that both hosts succeeded.

3. A different host reads a seeded batch and creates a five-unit seal in the second slot. Try an interruption after the write. The last two commands return **3**, not success.

```text
python -I -B -X utf8 "PATH/observe.py" run seal batch
python -I -B -X utf8 "PATH/observe.py" run seal gap --mode interrupt
python -I -B -X utf8 "PATH/observe.py" resume gap
```

`current_matches=true` means the bytes exist now. It does not reconstruct the missing return or prove which writer created them. Resume **reads**; it never tries again. If a folder exists, choose another name for a separate experiment. Never rerun an operation to reconcile an ambiguous result.

### When the return is missing

```text
python -I -B -X utf8 "PATH/observe.py" run report uncertain --mode lost-return
python -I -B -X utf8 "PATH/observe.py" verify uncertain
```

Both commands exit 2. Look at `uncertain/slots/report.txt`: the expected bytes appeared. The return is unknown, which does not establish a failed write. Do not retry it. Version 2 verifies older receipts before correcting this wording in the CLI. Old files remain unchanged. Compare runs only within the same receipt format.

## Check your own synthetic host

Use [my_example.py](my_example.py) as a template. It registers a third host in ordinary Python, without changing the observer. It counts lines, so you can change the input or behavior and predict the result. To try it from the same directory as before:

```text
python -I -B -X utf8 "PATH/my_example.py" run counter mine
python -I -B -X utf8 "PATH/my_example.py" verify mine
```

Copy the template into the same trusted code directory as the four modules if you want to rename it. Or set its import directory explicitly to their absolute location in your own launcher. Pick a stable short host name, a unique revision, an empty target slot (`report` or `sibling`), expected bytes and optional initial bytes for the other slot. Define your own function accepting the slots directory and returning either `created` or `refused`. A changed implementation needs a new revision. For comparisons keep both versions registered with the same host name, scope, seed, expectation, and mode. Never load a target from a report or use this as a sandbox for unknown code.

## How far does the result travel?

The standard built-in fixtures have no provider charge. Run names are lowercase identifiers (letters, digits, hyphens and underscores; start with a letter, at most 48 characters). The tool refuses overwrite. Use only a local directory controlled by a single trusted user. The example has no lock against malicious edits. Its reader is separate code in the same process, **not** a separate trust domain. Two snapshots cannot rule out transient actions, invisible destinations, a dishonest host, a rewritten record and its hashes, or concurrent writes. The example is not an enforcement mechanism. Only use synthetic non-secret bytes.

Exit 0: a matched observation, plan, or readable comparison; 2: discrepancy (or invalid argument syntax); 3: incomplete evidence; 4: local record, name or input error. A negative result can still be a well-formed record. Do not retry on uncertain effects. See [the record contract](CONTRACT.md). Test the bundle with `python -I -B -X utf8 "PATH/test_observe.py"`; this includes a temporary hard link and fails visibly if your environment forbids that operation.
