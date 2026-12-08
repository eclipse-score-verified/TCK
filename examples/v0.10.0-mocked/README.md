# Example: mocked vendor run for S-CORE v0.10.0

A complete vendor bundle for S-CORE v0.10.0 that passes `tck verify`. You do not need
module clones, network access or a `reference_integration` build.

**This is not a real verification.** The evidence is mocked, and the baseline is the
development fixture (`tests/fixtures/v0.10.0-dev-baseline.json`). The shipped
`baselines/v0.10.0.json` has no product SBOM pinned, so it refuses all verdicts. The
report says `S-CORE v0.10.0-DEV-FIXTURE` for this reason.

## What is mocked

`evidence/` is what `tck sbom` and `tck test` write into `tck-out/`. This example does not
run those two steps. It runs only `tck bundle` and `tck verify`.

| File | Real | Mocked |
| --- | --- | --- |
| `sbom.spdx.json` | v0.10.0 module versions and release commits (`score-tck-base-commit`) | Vendor `HEAD` commits (`c0ffee…`) and the number of vendor commits on top. `score_baselibs` is the unmodified release (0 on top). |
| `tests.json` | `reference_integration` v0.10.0 commit `ca2a5f03` | Tested module commits (equal to the SBOM heads) and Bazel exit code 0 |
| `junit/…/test.xml` | Directory layout from `bazel-testlogs` and the v0.10.0 test case names | All 5 platform integration tests passed |

`score_kyron` has a test result but is not in the v0.10.0 SBOM. The TCK collects the
result and ignores it in the verdict. `score_baselibs` and `score_persistency` have no
platform test in v0.10.0, so the report shows them as gaps.

## Run it

Use the repository root:

```sh
cp -r examples/v0.10.0-mocked/evidence tck-out          # 'bundle' writes into tck-out/
KEYS=$(mktemp -d)
ssh-keygen -q -t ed25519 -N '' -C vendor@example.com -f "$KEYS/vendor_key"
echo "vendor@example.com $(cat "$KEYS/vendor_key.pub")" > "$KEYS/allowed_signers"

# Vendor: evaluate the evidence, write report.json and summary.md, sign the manifest
bazel run //:cli -- bundle --baseline tests/fixtures/v0.10.0-dev-baseline.json \
    --baseline-sbom tests/fixtures/v0.10.0-baseline.spdx.json --key "$KEYS/vendor_key"

# S-CORE Verified: check the signature, the manifest and the verdict
bazel run //:cli -- verify --baseline tests/fixtures/v0.10.0-dev-baseline.json \
    --baseline-sbom tests/fixtures/v0.10.0-baseline.spdx.json \
    --out tck-out --allowed-signers "$KEYS/allowed_signers" --identity vendor@example.com
```

Expected output:

```
bundle: OK (S-CORE v0.10.0-DEV-FIXTURE)
verify: OK (S-CORE v0.10.0-DEV-FIXTURE)
```

and `tck-out/summary.md`:

| Module | Mandatory | Version | Commits on top | SBOM + binding | Platform tests |
|---|---|---|---|---|---|
| score_baselibs | yes | 0.2.17 | 0 | pass | gap: no platform integration test in v0.10.0 |
| score_communication | yes | 0.6.0 | 3 | pass | 1/1 passed |
| score_logging | yes | 0.2.6 | 1 | pass | 1/1 passed |
| score_lifecycle | yes | 0.10.0 | 2 | pass | 1/1 passed |
| score_persistency | yes | 0.4.0 | 1 | pass | gap: no platform integration test in v0.10.0 |
| score_time | yes | 0.3.1 | 1 | pass | 1/1 passed |

To see a failure, add `<failure/>` to one `test.xml` in `tck-out/` and run `verify` again.
The result is `NON-CONFORMANT`, because the file differs from the signed manifest and the
platform test failed.

## Artifacts to upload as proof

Upload the complete `tck-out/` directory after `bundle`. Every file is necessary: the
manifest lists all of them, and `verify` rejects a bundle that has a missing or an
additional file.

| File | Made by | Proves |
| --- | --- | --- |
| `sbom.spdx.json` | `tck sbom` | Each mandatory module is based on the v0.10.0 release commit. Shows the vendor commits on top. |
| `tests.json` | `tck test` | The tests ran from the pinned `reference_integration` commit, on the module commits in the SBOM, and Bazel completed |
| `junit/platform_integration_tests/communication/communication/test.xml` | `tck test` | Platform test result |
| `junit/platform_integration_tests/lifecycle/lifecycle/test.xml` | `tck test` | Platform test result |
| `junit/platform_integration_tests/logging/logging/test.xml` | `tck test` | Platform test result |
| `junit/platform_integration_tests/time/time/test.xml` | `tck test` | Platform test result |
| `junit/platform_integration_tests/kyron/kyron/test.xml` | `tck test` | Platform test result (not in the verdict for v0.10.0) |
| `report.json` | `tck bundle` | Verdict per module, TCK version and `tck_sha256`, baseline SBOM sha256 |
| `summary.md` | `tck bundle` | The verdict as a readable table |
| `manifest.sha256` | `tck bundle` | sha256 of every file above |
| `manifest.sha256.sig` | `tck bundle` | Vendor SSH signature of the manifest |

Give these items separately, not in the bundle. A bundle must not supply its own trust
anchor:

- **The vendor public key and identity**: the `allowed_signers` line
  (`vendor@example.com ssh-ed25519 AAAA…`). Register it with S-CORE Verified before the
  upload.
- **The TCK commit used.** `verify` must run the same TCK, because `report.json` records
  `tck_sha256`, and a different TCK version gives
  `bundle was produced with a different TCK version than the one verifying it`.

Do not upload module sources, the baseline or the product SBOM. The verifier has the
baseline and the SBOM. The commit hashes are the only data in the bundle that come from
the private repositories.
