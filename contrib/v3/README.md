# Trying the v3 metrics

The experimental format from [#141](https://github.com/piotrkochan/ssl_exporter/issues/141)
lets one expiry query cover network probes, files, keystores, Kubernetes Secrets
and kubeconfigs. You can try it on one module at a time. The exporter still
serves its own metrics at `/metrics` as before.

```yaml
modules:
  web:
    prober: https
    metrics:
      format: both
      certificate_info: true
      certificate_san: false
      certificate_emails: false
      certificate_organizational_units: false
```

1. Check the configuration with `ssl_exporter --config.check --config.file=ssl_exporter.yaml`.
   Rename any mapped Secret labels that collide with the new labels.
2. Scrape `/probe?module=web&target=example.com:443`. In `both` mode, compare
   the dates from each format. Shared metrics appear once. Check your scrape
   limits before enabling this on large inventories.
3. Load [the v3 rules](ssl_exporter.rules.yml) in Prometheus and import
   [the dashboard](dashboard.json) into Grafana. The inventory panel uses
   the recording rule `ssl:certificate_expiry_timestamp_seconds`. Adjust the
   `job="ssl"` selector to match your scrape job. Keep only one copy of each
   alert active for a target while migrating.
4. Switch to `format: v3` once the queries work. To roll back, remove the
   module's `metrics` block and restore the old rules and dashboard. Existing
   time series keep their original names.

## Certificate inventory

| Question | PromQL |
| --- | --- |
| Days left per certificate | `(ssl_certificate_not_after_timestamp_seconds - time()) / 86400` |
| Days until the earliest expiry per probe | `(ssl_certificate_earliest_expiry_timestamp_seconds - time()) / 86400` |
| Which certificates aren't valid yet? | `ssl_certificate_not_before_timestamp_seconds > time()` |
| Which scans found no certificates? | `ssl_certificates == 0` |
| How many expired certificates did each scan find? | `ssl_certificates_expired` |
| Which probes used most of their budget? | `ssl_probe_duration_seconds / ssl_probe_timeout_seconds > 0.8` |

The two counts are gauges. Their names avoid the `_count` suffix that
`promtool` expects on histogram and summary components.

The dates carry `source`, `role`, `fingerprint_sha256` and the location labels
below. A fingerprint is the lowercase SHA-256 digest of the DER certificate.
A renewal changes the fingerprint. The probe summaries keep the same labels.

| Source | Location |
| --- | --- |
| `tcp`, `https`, `http_file` | Scrape target |
| `file`, `keystore` | `file` |
| `kubernetes` | `namespace`, `secret`, `key` and configured Secret labels |
| `kubeconfig` | `kubeconfig`, `name`, `type` |

The same certificate in two Secrets counts twice. Repeated PEM blocks or
keystore aliases at one location count once. The v2 output still groups by
issuer CN and serial number within a location. Distinct certificates that
share those fields can therefore appear as a single entry in v2.

The TLS peer's first certificate has role `leaf`. The exporter marks other
certificates as `ca` when their CA flag is set and `unknown` otherwise.
An empty scan emits zero counts and omits the earliest date. The probe can
still fail, for example when no TLS Secrets match. An incomplete scan can
return individual dates without summaries. Check `ssl_probe_success` as well.

`ssl_certificate_info` adds `subject_cn`, `issuer_cn`, `serial_number`,
`public_key_algorithm` and `signature_algorithm`. Set `certificate_info: false`
to omit it. The recording rule falls back to the dates and the alerts use
the fingerprint when the subject CN is missing.

`certificate_san` adds a series per distinct DNS name and IP address to
`ssl_certificate_san_info{type,value}`. Email addresses use the same family
with `type="email"` and require `certificate_emails`. Organizational units use
`ssl_certificate_organizational_unit_info{value}`. These settings affect only
v3. In `both` mode, v2 still exposes the original metadata, including emails.

## TLS and OCSP

- `ssl_probe_info{prober}` replaces `ssl_prober`. Probe success, duration,
  error reasons and `ssl_tls_version_info` keep their names.
- `ssl_chain_verified` is 1 on successful verification and 0 on a known
  certificate verification failure. Skipped verification produces no sample.
  Verified paths have their own `ssl_chain_length` and
  `ssl_chain_earliest_expiry_timestamp_seconds` per zero-based `chain_index`.
  Index 0 has the latest minimum expiry. Indices can change between probes.
  `ssl_chain_certificate_not_before_timestamp_seconds` and
  `ssl_chain_certificate_not_after_timestamp_seconds` include the zero-based
  `position` starting at the leaf. These paths don't increase inventory counts.
- Negotiated TLS parameters move to `ssl_tls_cipher_suite_info` and
  `ssl_tls_key_exchange_info`. The cipher probe reports
  `ssl_tls_cipher_suite_supported`, `ssl_tls_cipher_suite_testable` and
  `ssl_tls_key_exchange_supported`. Go can't select individual TLS 1.3 suites.
  The negotiated suite has support 1. Untested alternatives have no support
  sample. A probe that times out skips caching the incomplete results.
- `ssl_ocsp_status{status="revoked"} == 1` checks both OCSP sources.
  A parsed response emits three states (`good`, `revoked`, `unknown`) with
  one active per `source` (`stapled` or `responder`). Missing and malformed
  responses have no status. Check `ssl_ocsp_stapled` and
  `ssl_ocsp_responder_success` for availability. The four time fields use
  `ssl_ocsp_<field>_timestamp_seconds` with `produced_at`, `this_update`,
  `next_update` or `revoked_at`. Missing timestamps are omitted.

## Cost and checks

One certificate in each of 10,000 Secrets gives these inventory sample counts
in the benchmark. This excludes the general probe metrics and historical series.

| Output | Samples |
| --- | ---: |
| v2 | 20,000 |
| v3 with info disabled | 20,003 |
| v3 defaults | 30,003 |
| v3 with info and five SANs per certificate | 80,003 |
| both with default settings | 50,003 |

Run these commands from the repository root. The benchmark measures collection
and text encoding for 100, 1,000 and 10,000 occurrences. It reports allocations
and response sizes before and after gzip. The Kubernetes case reuses one
certificate across Secrets. The PEM case uses distinct certificates.

```sh
go test ./prober -run '^$' -bench '^BenchmarkInventory$' -benchmem
promtool check rules contrib/v3/ssl_exporter.rules.yml
(cd contrib/v3 && promtool test rules rules.test.yml)
```

One local run with `-benchtime=1x` produced these sizes for 10,000 occurrences.
Sizes cover the encoded inventory, before HTTP headers.

| Output | Secrets, text | Secrets, gzip | PEM, text | PEM, gzip |
| --- | ---: | ---: | ---: | ---: |
| v2 | 7.21 MB | 90 KB | 3.95 MB | 59 KB |
| v3 defaults | 7.96 MB | 106 KB | 7.69 MB | 1,138 KB |
| v3 without info | 4.55 MB | 61 KB | 4.65 MB | 730 KB |
| both | 15.17 MB | 197 KB | 11.64 MB | 1,198 KB |

The PEM fixture has consecutive serial numbers, two shared DNS names and
empty subject and issuer CNs. Its v2 labels compress unusually well. Each
v3 fingerprint differs, while all Secrets in the other fixture share one
fingerprint. Check scrape sizes on a representative target before rollout.
