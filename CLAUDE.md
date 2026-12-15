# asobi_dgram_gw

The internet-facing UDP gateway of asobi's datagram plane, and the wire codec
asobi shares with it. Extracted from widgrensit/asobi so that it can be a Hex
package asobi depends on: while it lived in asobi's `apps/`, the published
asobi package named an application it could not install.

## Boundaries
- asobi depends on this package. This package never depends on asobi, nova,
  kura or shigoto: the gateway release must not carry the engine.
- Dependencies stay at OTP, `seki` and `telemetry`. Anything more needs a reason
  that holds for a process parsing packets from the internet.
- Configuration lives in the `asobi` application environment on purpose (see
  `asobi_dgram_env`). Do not move it to `asobi_dgram_gw` without changing asobi
  in the same release.
- The gateway release and container image are built in asobi (relx release
  `asobi_dgram`, `docker-publish-gateway.yml`), not here.
- Design decisions are asobi's ADRs 0012 and 0013, in widgrensit/asobi.

## Releases
- Every merge to main that carries a feat or fix tags a release, and CI
  publishes it to Hex with Workload Identity. Never run `rebar3 hex publish` by
  hand.
- Never edit the `vsn` in `src/asobi_dgram_gw.app.src`; it comes from the tag.
- A change to the shared codec (`asobi_dgram`, `asobi_dgram_link`) is a wire
  change: release it here, then bump asobi to the new version.
- Any change to the byte layout of `asobi_dgram` or `asobi_dgram_link` is a
  breaking (`!`) release and bumps `asobi_dgram_link:version/0`. The golden-byte
  tests in `asobi_dgram_tests` and `asobi_dgram_link_tests` fail on any such
  change. Both ends refuse a peer on another version and log
  `dgram_link_version_mismatch`.
- The handshake envelope (an 18-byte greeting and a 34-byte answer, each led by
  `Version:16/little`) never changes, in any version.
- The engine image and the gateway image must run the same `asobi_dgram_gw`
  version.
- `asobi_dgram_env` folds in only the keys the gateway reads (`role`, `dgram`,
  `dgram_link_secret`). The engine's keys are asobi's.
- The dependency boundary is tested in `asobi_dgram_gw_tests`
  (`gateway_application_is_minimal`). Widening it is a design change, not a fix.
