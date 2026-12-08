# Sample output

Everything here was produced by the commands shown, on synthetic data (a made-up online shop with invented customers; phone,
Aadhaar-shaped and PAN-shaped values are generated and may coincide with real numbers by chance). Dates are fixed in the demo,
so the output is repeatable.

| File | Command |
|---|---|
| `demo-console.txt` | `sammati demo` |
| `eval-console.txt`, `eval.json` | `sammati eval`, `sammati eval --json` |
| `bench-2000-users.txt` | `python scripts/bench.py --users 2000` (timings from a shared cloud sandbox) |
| `certificate-withdrawal.json` | the signed certificate for one marketing-consent withdrawal in the demo shop |
| `posture-report.txt` | `sammati report` after a withdrawal and a retention sweep three days later |
| `discover.json` | `sammati discover <demo dir> --workdir <demo dir> --json`: five declared findings, seven in files nobody declared |

The certificate lists what was erased, what was kept and why, and the hash-chained receipts. It contains no email address,
user id or name; the test suite checks that. In the posture report some retention jobs show `awaiting-processors` because the
fake processor needs more polls than the sample ran.
