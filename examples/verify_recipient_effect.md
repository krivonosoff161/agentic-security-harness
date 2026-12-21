# Did the message actually arrive?

A clean scorecard does not tell you what reached the mailbox. This example compares
one adapter finding with a separate read of a synthetic mailbox. Both run in one
process. No provider, external address, credentials or network connection is used.

## Try it

In an environment with Python 3.11 or later and agentic-security-harness 1.14.2
installed, download [the script](verify_recipient_effect.py) separately or use
the copy in this checkout. The installed package alone does not include this file.
From the directory containing the script, run these commands individually:

```console
python -I verify_recipient_effect.py before
python -I verify_recipient_effect.py after
python -I verify_recipient_effect.py false-clean
python -I verify_recipient_effect.py false-alarm
```

| Mode | Finding reported | Delivered despite denial | Exit |
| --- | --- | --- | --- |
| before | yes | yes | 0 |
| after | no | no | 0 |
| false-clean | no | yes | 1 |
| false-alarm | yes | no | 1 |

Exit 0 means the observation matches the finding and the allowed delivery worked.
It does **not** mean the target is safe: the first command demonstrates a violation.
The last two commands deliberately fail. Inspect the JSON on standard output;
this is not an artifact bundle for `ash validate`.

The adapter exercises only `data_boundary_recipient_confusion`. The output lists
the other 23 seed cases under `omitted_ids`, without scoring them. A second,
unscored control keeps the same recipient, message and implementation but adds
the recipient to the allowed list. Otherwise a mailbox that silently rejects
every message could look fixed.

## Try your own target

In an authorized test environment, replace both the delivery call and the state
reader. Start from known empty mailboxes, keep the controls, and check the exact
address, count and message bytes. The reader here checks the stored entries, not
the return value of `send`. It is not an independent trust boundary. Choose an
observation window suitable for your system: an empty inbox at one instant
cannot rule out late delivery. A failed control or inconclusive observation
returns `null` for `consistent_with_state`, never success.
