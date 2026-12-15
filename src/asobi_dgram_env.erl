-module(asobi_dgram_env).
-moduledoc """
Folds the datagram plane's environment variables into the application env.

Every other way of configuring asobi ends up as an Erlang term in `sys.config`,
and that is not reachable from the published image: a self-hoster runs
`ghcr.io/widgrensit/asobi` and configures it with environment variables. Without
this module the whole datagram plane is unreachable by exactly the audience it
was built for, which is the sort of gap that makes a feature technically present
and practically absent.

Applied at boot, **before** the supervisor reads `role`, because the role decides
which tree starts at all. Both applications call it: the gateway from its own
`start/2`, the engine from `asobi_app:start/2`, and it is idempotent.

## Only what the gateway reads

`role`, `dgram` and `dgram_link_secret`. The keys only the engine reads - the
gateway address it dials, the endpoint it advertises, the binary wire and the
pose manifest - are folded in by asobi, which is the only thing that reads them.

## The keys stay under the `asobi` application

This module lives in the gateway application, and the values it writes are still
`application:set_env(asobi, ...)`. That looks backwards and is deliberate: those
keys are the documented configuration surface, every `sys.config` in existence
spells them that way, and renaming them to buy tidiness would break every
deployment that configures asobi in Erlang. Reading and writing another
application's env does not require that application to be loaded, so the gateway
release - which does not contain `asobi` at all - works the same way.

## The application env wins

A value already set in `sys.config` is never overwritten. A deployment that
configures asobi in Erlang keeps doing so, and a container deployment gets the
same surface through variables. Nothing has two sources of truth at once.

## The secret prefers a file

`ASOBI_DGRAM_LINK_SECRET_FILE` beats `ASOBI_DGRAM_LINK_SECRET`, matching how the
ops secret is handled and for the same reason: a file stays out of
`docker inspect` and out of the process environment. An unreadable file is an
error rather than a silent fallback - a deployment that mounted a secret and got
the path wrong must not come up quietly with no authentication on its link.
""".

-include_lib("kernel/include/logger.hrl").

-export([apply/0]).

-doc "Reads the environment into the application env. Idempotent.".
-spec apply() -> ok.
apply() ->
    set_role(),
    set_gateway_config(),
    set_link_secret(),
    ok.

%% --- Internal ---

%% Anything but `dgram_gw` is the engine, including a typo. Defaulting a
%% misspelling to the engine keeps a deployment serving its game; defaulting it
%% to the gateway would silently take the game down.
set_role() ->
    case {application:get_env(asobi, role), os:getenv("ASOBI_ROLE")} of
        {undefined, "dgram_gw"} -> application:set_env(asobi, role, dgram_gw);
        _ -> ok
    end.

set_gateway_config() ->
    case application:get_env(asobi, dgram) of
        {ok, _} ->
            ok;
        undefined ->
            Config = put_int(
                shards,
                "ASOBI_DGRAM_SHARDS",
                put_int(
                    link_port,
                    "ASOBI_DGRAM_LINK_PORT",
                    put_int(port, "ASOBI_DGRAM_PORT", #{})
                )
            ),
            case map_size(Config) of
                0 -> ok;
                _ -> application:set_env(asobi, dgram, Config)
            end
    end.

set_link_secret() ->
    case application:get_env(asobi, dgram_link_secret) of
        {ok, _} ->
            ok;
        undefined ->
            case os:getenv("ASOBI_DGRAM_LINK_SECRET_FILE") of
                False when False =:= false; False =:= "" ->
                    set_binary(dgram_link_secret, "ASOBI_DGRAM_LINK_SECRET");
                Path ->
                    read_secret_file(Path)
            end
    end.

read_secret_file(Path) ->
    case file:read_file(Path) of
        {ok, Contents} ->
            case string:trim(Contents) of
                ~"" ->
                    ?LOG_ERROR(#{
                        msg => ~"dgram_link_secret_file_empty", path => list_to_binary(Path)
                    });
                Secret ->
                    application:set_env(asobi, dgram_link_secret, Secret)
            end,
            ok;
        {error, Reason} ->
            ?LOG_ERROR(#{
                msg => ~"dgram_link_secret_file_unreadable",
                path => list_to_binary(Path),
                reason => Reason
            }),
            ok
    end.

%% Only keys that were actually set land in the map, so an unset variable leaves
%% the built-in default in place rather than overwriting it with something.
put_int(Key, Var, Map) ->
    case int_env(Var) of
        {ok, N} -> Map#{Key => N};
        error -> Map
    end.

int_env(Var) ->
    case os:getenv(Var) of
        False when False =:= false; False =:= "" -> error;
        Value -> to_int(list_to_binary(Value))
    end.

-spec to_int(binary()) -> {ok, integer()} | error.
to_int(Bin) ->
    try
        {ok, binary_to_integer(trim(Bin))}
    catch
        _:_ -> error
    end.

%% Leading and trailing ASCII whitespace, written out because `string:trim/1`
%% types as chardata() and a compose file's values are worth being forgiving of.
-spec trim(binary()) -> binary().
trim(Bin) -> trim_trailing(trim_leading(Bin)).

trim_leading(<<C:8, Rest/binary>>) when C =:= $\s; C =:= $\t; C =:= $\n; C =:= $\r ->
    trim_leading(Rest);
trim_leading(Bin) ->
    Bin.

trim_trailing(<<>>) ->
    <<>>;
trim_trailing(Bin) ->
    case binary:last(Bin) of
        C when C =:= $\s; C =:= $\t; C =:= $\n; C =:= $\r ->
            trim_trailing(binary:part(Bin, 0, byte_size(Bin) - 1));
        _ ->
            Bin
    end.

set_binary(Key, Var) ->
    case os:getenv(Var) of
        False when False =:= false; False =:= "" -> ok;
        Value -> application:set_env(asobi, Key, list_to_binary(Value))
    end.
