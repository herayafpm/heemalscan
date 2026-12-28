# HS025 Detection Corpus

> [Bahasa Indonesia](README.md) | **English**

All fixtures are synthetic data created for HeemalScan testing and maintained alongside the project code. The `diagnostic-baseline-hash` case reuses a diagnostic string from the [detection engine tests](../../internal/detect/scan_test.go). Credential fixtures use placeholders. Dynamic pattern references are written as text inside literals, documentation, or comments. Archives are built from fixture contents and read as data without executing their contents.

The [corpus manifest](../../internal/agentclient/testdata/detection-corpus.json) stores the labels and byte recipes under test. `signal` marks indicators intentionally embedded for detection measurement. `clean` marks benign examples, including controls that resemble indicators. `findings` records the rules and actions the current baseline must report. `note` explains cases where the result differs from the label. Inspection and analysis status, coverage reasons, and archive member numbers are also checked.

| Group | Fixtures | Use |
| --- | ---: | --- |
| `tuning` | 7 | Working examples for rule iteration. |
| `evaluation` | 83 | Fixed measurement for the baseline bundled in the binary. |
| `policy` | 4 | Quarantine feasibility tests by the agent with [synthetic test-only signatures](../../internal/agentclient/testdata/detection-corpus-policy.json). |

The test rejects identical bytes across groups, including archive member contents. Preserve this separation when adding fixtures. Synthetic signatures are embedded in the test binary. The baseline score uses the `evaluation` group.

## How to run

Run from the repository root on Linux amd64. ZIP requires kernel `memfd` support. The stream tests also run in the Linux Go CI job.

```sh
go test -count=1 -v ./internal/agentclient -run '^TestDetectionCorpus$'
```

To test the agent file path and dashboard upload, use a Linux host that provides `cgroup v2` with CPU, memory, and PID controllers. The following commands run binaries freshly built from this repository inside a temporary cgroup. The script requires root to create the cgroup and drop worker privileges to UID/GID 65534.

```sh
mkdir -p .cache/corpus
CGO_ENABLED=0 go build -o .cache/corpus/heemalscan-worker ./cmd/worker
CGO_ENABLED=0 go test -c -o .cache/corpus/agentclient.test ./internal/agentclient
sudo bash tests/corpus/sandbox.sh .cache/corpus/heemalscan-worker .cache/corpus/agentclient.test
```

The `rules=` output records fixture counts per coverage status, TP, TN, FP, FN, precision, recall, and the IDs of incorrect cases. The unit of measurement is one fixture. Any finding counts as a positive signal, while clean fixtures with incomplete inspection or analysis and no findings still count toward coverage. See the [HS025 results](../../docs/en/VALIDATION.md#detection-corpus-validation-hs025) for baseline numbers and interpretation limits.
