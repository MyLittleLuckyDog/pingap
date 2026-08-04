# mTLS client-certificate verification (opt-in, per certificate entry)

Status: implemented on branch `mtls-client-verify`, not yet merged to
`webcash-deploy`, not yet deployed anywhere. Built for webcash.work's S2S
(service-to-service) auth work — see `work-sso/ARCHITECTURE.md` §13 D10 for
the product-level decision this implements.

## What this adds

Two new optional fields on `[certificates.x]` entries
(`pingap-config/src/common.rs`):

```toml
[certificates.mtls_test]
tls_cert = "..."
tls_key = "..."
domains = "mtls-test.internal"
verify_client = true
client_ca_cert = "/path/to/internal-ca-bundle.pem"   # or inline PEM/base64
```

When `verify_client` is unset (the default, and the state of every existing
certificate entry in this deployment today), behavior is unchanged. This is
an additive, opt-in feature with zero effect on any certificate that doesn't
set it.

## Why per-certificate-entry, not per-listener

`[servers.x]` listeners in this deployment are frequently shared across many
unrelated hosts via SNI (`00-base.toml`'s `[servers.https]` on `0.0.0.0:443`
alone multiplexes ~80 hostnames: login, gitlab, gbrain, marker, work_os, and
~70 `*.we-ax.webcash.work` app subdomains). Scoping the config to the
certificate entry, resolved per-SNI inside
`GlobalCertificate::certificate_callback`
(`pingap-certificate/src/dynamic_certificate.rs`), lets one certificate opt
in without touching the shared listener's other ~80 hosts.

**Hard constraint this implies, not yet enforced in code (see Known
limitations, #3 below): a `verify_client` certificate must never be reachable
by TLS session resumption from a non-`verify_client` certificate on the same
listener.** In practice this means: give any `verify_client` certificate
entry its own dedicated `[servers.x]` listener (own `SslAcceptor`, own
session-ticket key space), never a domain covered by a wildcard/default cert
shared with non-mTLS hosts. See "Known limitations" #1.

## The five patch points

| # | File | What |
|---|---|---|
| 1 | `pingap-config/src/common.rs` | `CertificateConf::verify_client` / `client_ca_cert` fields; `CertificateConf::validate()` hard-rejects a config where `verify_client=true` and the CA bundle is missing/unparseable/combined with `is_ca`. This is the primary fail-closed guarantee — wired via `Config::validate()` from `src/main.rs:503` (aborts boot) and `src/plugin/admin.rs:418` (rejects a live reload, HTTP 400, old config stays live). |
| 2 | `pingap-certificate/src/tls_certificate.rs` | `TlsCertificate::client_ca: Option<Arc<X509Store>>`, built in `TryFrom<&CertificateConf>` via `X509StoreBuilder` (no `set_default_paths()` — only the operator's bundle is trusted, never the system CA set). `Debug` is now hand-written (`X509Store` has no `Debug` impl upstream) rather than derived. This `TryFrom` `Err` path is defense-in-depth only, **not** the fail-closed guarantee by itself — see Known limitations #2. |
| 3 | `pingap-certificate/src/dynamic_certificate.rs` | `certificate_callback` calls `ssl.set_verify(PEER \| FAIL_IF_NO_PEER_CERT)` + `ext::ssl_set_verify_cert_store` only when the SNI-resolved cert has `client_ca = Some(..)`. Every other cert takes a code path that never reaches `set_verify` — OpenSSL's connection-level default is `SSL_VERIFY_NONE`, and nothing in this codebase sets a verify mode at the shared `SSL_CTX`/`SslAcceptor` level (grepped, zero hits), so this is provably scoped to opted-in SNIs only, modulo Known limitations #1. |
| 4 | `pingap-core/src/ctx.rs` | `ConnectionInfo`/`DigestDetail` gain `tls_client_org` / `tls_client_serial`, populated from `SslDigest.organization` / `SslDigest.serial_number` — fields pingora already extracted from the TLS peer certificate (`pingora-core/src/protocols/tls/boringssl_openssl/stream.rs`, `SslDigest::from_ssl`) but pingap never read. Zero pingora-core changes needed. |
| 5 | `pingap-proxy/src/server.rs` | `upstream_request_filter` sets `X-Webcash-Client-Org` from `ctx.conn.tls_client_org` when `Some`, and **unconditionally `remove_header`s it otherwise** — not "skip insertion," which would leave an attacker-supplied value on the request untouched (`upstream_response` starts as a clone of the raw inbound headers). `insert_header` is full-replace (`http::HeaderMap::insert`), never merge, so a legitimate value always wins over anything the client sent. |

Identity is carried as **Organization (O=)**, not CN — `SslDigest` already
extracts O= and serial but not CN, so using O= keeps the whole patch scoped
to pingap; extracting CN would require changing `pingora-core`'s
cross-cutting `SslDigest` struct, out of scope here. Client certificates
minted for this feature should carry the service name in `O=` (e.g.
`O=work-os`, `O=marker`) and **must use ASCII-only values** — `insert_header`
rejects non-ASCII header values and fails the whole request rather than
mangling it (fail-closed, but worth knowing when issuing certs).

## Process this went through

Reviewed by 3 independent agents against live source (API/type correctness,
security properties, blast-radius/regression risk) before implementation;
synthesized into one spec; implemented by 3 agents against disjoint files;
`cargo check --workspace` verified clean; then adversarially re-verified by
2 more agents specifically trying to refute the fail-closed/isolation and
no-header-spoofing claims.

The pre-implementation security review caught two real gaps in the original
design before any code was written: (a) the original fail-closed plan relied
solely on the `TryFrom` `Err` path, which `parse_certificates` soft-skips
(logs and continues) rather than rejecting — fixed by moving the hard
enforcement into `CertificateConf::validate()`; (b) the original header logic
skipped insertion on `None` instead of stripping-then-conditionally-inserting,
leaving a forgeable path — fixed as shown in point 5 above. Both fixes are in
the diff and were independently re-confirmed by the adversarial pass.

## Known limitations

**1. TLS session resumption bypasses `certificate_callback` entirely — a
real gap on any listener that shares mTLS and non-mTLS hosts.** OpenSSL does
not invoke the certificate-selection callback (`SSL_set_cert_cb`) on a
resumed handshake (`s->hit` in `statem_srvr.c`), so `set_verify` never runs
for a resumed session. On a listener serving *only* mTLS-uniform hosts this
is harmless (resumption only ever proves "same client that completed the
original verified handshake"). On a listener shared with non-mTLS hosts —
e.g. the live `0.0.0.0:443` — a client could establish a full session against
an *unrelated non-mTLS* host on that listener, then resume that session's
ticket while sending a `Host:` header for the mTLS host, skipping
verification entirely (session tickets aren't SNI-bound; pingap routes on
the `Host` header, not SNI, at the HTTP layer). **Do not place a
`verify_client` certificate on a listener that also serves non-mTLS hosts
until this is separately addressed** (candidates: disable session
resumption/tickets on any listener carrying a `verify_client` cert, or add a
second, downstream enforcement layer that doesn't rely solely on the TLS
handshake having actually requested a cert). Not yet fixed; tracked here
because the fix is architectural, not a local diff.

**2. (Fixed, re-verified adversarially — keep for history)** the Let's
Encrypt auto-renewal path (`pingap-acme/src/lets_encrypt.rs::handle_successful_renewal`)
did not call `CertificateConf::validate()` — unlike boot and the admin API,
it could install a certificate update without the fail-closed check ever
running. Fix: `handle_successful_renewal` now runs
`config.certificates.values().try_for_each(|c| c.validate())` before calling
the local `try_update_certificates` (the only call site that actually
installs the new cert map via `provider.store(..)`); on `Err` it logs,
notifies, and returns without installing — the previously-serving
certificates keep running unchanged. Adversarial re-verification confirmed
the gate sits strictly before the install call, validates the freshly
reloaded (not stale) config, and that the other two install call sites
(`src/main.rs` boot, `src/process/auto_restart.rs` hot-reload/fs-watch) were
already gated pre-existing and needed no change. Residual notes from that
pass, not blocking: (a) the fail-closed branch doesn't update
`set_current_config`, so a broken *unrelated* cert in the config causes
`LetsEncryptTask` to keep retrying the same renewal roughly every 10 minutes
indefinitely — pre-existing non-convergent-retry pattern (the sibling
pre-existing error branch has the same behavior), now just reachable one
more way; worth watching for Let's Encrypt rate-limit exhaustion if this
ever fires in practice. (b) no dedicated test exercises this path yet
(`handle_successful_renewal` has no test harness at all, pre- or post-fix).

**3. (Fixed, then found incomplete by adversarial review, then fixed again —
keep for full history, this is the most instructive one)** `validate()`
originally rejected `verify_client` combined with `is_ca` but not combined
with `is_default`. First fix: added an `is_default` check mirroring the
`is_ca` one, in both `CertificateConf::validate()`
(pingap-config/src/common.rs) and `TlsCertificate::TryFrom`
(pingap-certificate/src/tls_certificate.rs). **Adversarial re-verification
found this fix checked the wrong predicate**: `parse_certificates()`
(pingap-certificate/src/dynamic_certificate.rs) inserts a certificate into
the same runtime "default" map slot (key `DEFAULT_SERVER_NAME = "*"`) for
*either* `is_default=true` *or* a `domains` entry that is literally `"*"` —
a config like `domains = "*"` reaches the identical default-fallback slot
without ever setting `is_default`, bypassing the first fix entirely. Worse
in this actual deployment: `[certificates.webcash]` is already
`is_default=true`; a second `verify_client=true, domains="*"` entry would
collide with it at the same `HashMap` key, and — because certificate
configs are iterated from an unordered `HashMap` — which one "wins" is
non-deterministic per process start: either every one of the ~80 hosts on
the shared listener suddenly demands a client certificate it can't present
(outage), or the mTLS certificate silently loses verification with no error
logged. Second, corrected fix: the guard now checks
`is_default=true OR domains contains a "*" entry` in both files, matching
what `parse_certificates()` actually does rather than only the field name
that usually implies it. Covered by three new tests in
`pingap-config/src/common.rs` (`test_verify_client_rejects_is_default`,
`test_verify_client_rejects_wildcard_domains`,
`test_verify_client_requires_client_ca_cert`) — `cargo test -p pingap-config
-p pingap-certificate` clean except the pre-existing, environment-dependent
`test_etcd_config_manger` (needs a live etcd on `127.0.0.1:2379`, unrelated
to this diff).

## Testing plan

Reproducible command set: `docs/mtls_local_test.sh` (only add a step to it
after actually running it — see the file's own header comment). Current
state:

- `./docs/mtls_local_test.sh build` — **verified working** (2026-08-04,
  release build clean in ~1m32s cold / instant when cached). Requires
  `OPENSSL_NO_VENDOR=1` (system openssl via pkg-config; the vendored
  openssl-sys build needs perl-FindBin + cmake, neither installed on this
  host) and a `protoc` binary (etcd-client, a hard dep of pingap-config
  unrelated to this diff, needs it; the script points at a stable extracted
  copy at `/home/webcash/setup/pingap-test/protoc/bin/protoc`, not a
  session-scratchpad path). Produces `target/release/pingap` — never copies
  it to `/usr/local/bin/pingap`.
- Not yet implemented, still needed per `work-sso` session notes: run it in
  the foreground (no `-d`, no `--admin`, no `--autoreload`/`--autorestart`)
  on a scratch port against a scratch config directory containing only a new
  `[servers.mtls_test]` listener + `[certificates.mtls_test]` + a throwaway
  upstream — never `/etc/pingap/conf.d`. Also still needed: a test CA +
  client certificate (`O=` value ASCII-only, see above) and a dummy upstream
  that echoes back `X-Webcash-Client-Org` so a test client can see it
  arrived correctly.

This never touches the live `pingap.service` process, its PID file, or its
config. See `work-sso/ARCHITECTURE.md` §13 D10 for why.
