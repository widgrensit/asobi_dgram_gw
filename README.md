# asobi_dgram_gw

The datagram gateway of [asobi](https://github.com/widgrensit/asobi): the
internet-facing UDP role of its datagram plane.

It receives client datagrams, rate-limits them, and relays them over an
authenticated link to the asobi engine, which does the game work. It also
holds the wire codec both sides share, which is why asobi depends on this
package and never the other way round. A gateway release carries this
application, `seki` and `telemetry`, and nothing of the engine.

## Using it

You do not normally add this package yourself. asobi depends on it, and the
gateway release and container image are built from the asobi repository.

```erlang
{deps, [{asobi_dgram_gw, "~> 1.0"}]}.
```

Configuration is read from the `asobi` application environment, so one
configuration serves both roles. This package folds in the variables the gateway
reads (`ASOBI_ROLE`, `ASOBI_DGRAM_PORT`, `ASOBI_DGRAM_LINK_PORT`,
`ASOBI_DGRAM_SHARDS`, `ASOBI_DGRAM_LINK_SECRET[_FILE]`); asobi folds in the
engine's. The engine and the gateway check each other's link protocol version
when they connect and refuse a mismatch. See
[the datagram plane guide](https://github.com/widgrensit/asobi/blob/main/guides/datagram-plane.md).

## Development

```sh
rebar3 compile
rebar3 eunit
rebar3 fmt --check
rebar3 xref
rebar3 dialyzer
```

The history up to its extraction lives in asobi, where it was
`apps/asobi_dgram_gw` and before that `src/dgram/`.

## License

Apache-2.0
