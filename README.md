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
{deps, [{asobi_dgram_gw, "~> 0.1"}]}.
```

Configuration is read from the `asobi` application environment and from
`ASOBI_*` variables, so one configuration serves both roles. See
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
