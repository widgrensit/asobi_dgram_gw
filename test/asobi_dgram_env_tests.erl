-module(asobi_dgram_env_tests).
-include_lib("eunit/include/eunit.hrl").

%% Folding environment variables into the application env.
%%
%% This is the only path by which a self-hoster running the published image can
%% reach the datagram plane at all, so "it parses" is the whole feature.

-define(VARS, [
    "ASOBI_ROLE",
    "ASOBI_DGRAM_PORT",
    "ASOBI_DGRAM_LINK_PORT",
    "ASOBI_DGRAM_SHARDS",
    "ASOBI_DGRAM_LINK_SECRET",
    "ASOBI_DGRAM_LINK_SECRET_FILE",
    "ASOBI_DGRAM_GATEWAY",
    "ASOBI_DGRAM_ENDPOINT",
    "ASOBI_DGRAM_POSE_FIELDS",
    "ASOBI_DGRAM_POSE_PERIOD",
    "ASOBI_BINARY_WIRE"
]).

-define(KEYS, [
    role, dgram, dgram_link_secret, dgram_gateway, dgram_endpoint, dgram_pose, binary_wire
]).

env_test_() ->
    {foreach, fun setup/0, fun cleanup/1, [
        {"nothing set changes nothing", fun empty_is_a_noop/0},
        {"the gateway role is opt-in and a typo is not it", fun role_typo_is_the_engine/0},
        {"ports and shards fold in", fun ports_fold_in/0},
        {"a configured sys.config always wins", fun app_env_wins/0},
        {"a secret file beats a secret variable", fun secret_file_wins/0},
        {"an unreadable secret file leaves no secret", fun secret_file_unreadable/0},
        {"the engine's own keys are left to asobi", fun engine_keys_are_not_read/0}
    ]}.

setup() ->
    Saved = [{K, application:get_env(asobi, K)} || K <- ?KEYS],
    [application:unset_env(asobi, K) || K <- ?KEYS],
    [os:unsetenv(V) || V <- ?VARS],
    Saved.

cleanup(Saved) ->
    [os:unsetenv(V) || V <- ?VARS],
    [application:unset_env(asobi, K) || K <- ?KEYS],
    [
        case V of
            undefined -> ok;
            {ok, Val} -> application:set_env(asobi, K, Val)
        end
     || {K, V} <- Saved
    ],
    ok.

%% --- Tests ---

empty_is_a_noop() ->
    ok = asobi_dgram_env:apply(),
    [?assertEqual(undefined, application:get_env(asobi, K)) || K <- ?KEYS].

%% Defaulting a misspelling to the engine keeps a deployment serving its game.
%% Defaulting it to the gateway would silently take the game down, which is a
%% much worse answer to the same typo.
role_typo_is_the_engine() ->
    os:putenv("ASOBI_ROLE", "dgram-gw"),
    ok = asobi_dgram_env:apply(),
    ?assertEqual(undefined, application:get_env(asobi, role)),

    os:putenv("ASOBI_ROLE", "dgram_gw"),
    ok = asobi_dgram_env:apply(),
    ?assertEqual({ok, dgram_gw}, application:get_env(asobi, role)).

ports_fold_in() ->
    os:putenv("ASOBI_DGRAM_PORT", "9000"),
    os:putenv("ASOBI_DGRAM_LINK_PORT", "9001"),
    os:putenv("ASOBI_DGRAM_SHARDS", "2"),
    ok = asobi_dgram_env:apply(),
    ?assertEqual(
        {ok, #{port => 9000, link_port => 9001, shards => 2}},
        application:get_env(asobi, dgram)
    ).

%% Nothing may have two sources of truth at once. A deployment that configures
%% asobi in Erlang keeps doing so, whatever the container image sets.
app_env_wins() ->
    application:set_env(asobi, dgram, #{port => 1234}),
    application:set_env(asobi, role, engine),
    os:putenv("ASOBI_DGRAM_PORT", "9000"),
    os:putenv("ASOBI_ROLE", "dgram_gw"),
    ok = asobi_dgram_env:apply(),
    ?assertEqual({ok, #{port => 1234}}, application:get_env(asobi, dgram)),
    ?assertEqual({ok, engine}, application:get_env(asobi, role)).

%% A file stays out of `docker inspect` and out of the process environment, which
%% is the whole reason to prefer one.
secret_file_wins() ->
    Path = tmp_file(<<"  from-the-file\n">>),
    os:putenv("ASOBI_DGRAM_LINK_SECRET", "from-the-variable"),
    os:putenv("ASOBI_DGRAM_LINK_SECRET_FILE", Path),
    ok = asobi_dgram_env:apply(),
    ?assertEqual({ok, ~"from-the-file"}, application:get_env(asobi, dgram_link_secret)),
    file:delete(Path).

%% NOT a silent fallback to the variable. A deployment that mounted a secret and
%% got the path wrong must not come up quietly with the wrong one - or with none.
secret_file_unreadable() ->
    os:putenv("ASOBI_DGRAM_LINK_SECRET", "from-the-variable"),
    os:putenv("ASOBI_DGRAM_LINK_SECRET_FILE", "/nonexistent/asobi-secret"),
    ok = asobi_dgram_env:apply(),
    ?assertEqual(undefined, application:get_env(asobi, dgram_link_secret)).

%% asobi reads these, in the engine, and folds them in itself. The gateway
%% parsing them too was two parsers for one key.
engine_keys_are_not_read() ->
    os:putenv("ASOBI_DGRAM_GATEWAY", "gateway:7778"),
    os:putenv("ASOBI_DGRAM_ENDPOINT", "udp.example.com:7777"),
    os:putenv("ASOBI_DGRAM_POSE_FIELDS", "x:100,y:100"),
    os:putenv("ASOBI_BINARY_WIRE", "1"),
    ok = asobi_dgram_env:apply(),
    [
        ?assertEqual(undefined, application:get_env(asobi, K), K)
     || K <- [dgram_gateway, dgram_endpoint, dgram_pose, binary_wire]
    ].

%% --- Helpers ---

tmp_file(Contents) ->
    Path = lists:flatten(
        io_lib:format("/tmp/asobi-dgram-env-~p", [erlang:unique_integer([positive])])
    ),
    ok = file:write_file(Path, Contents),
    Path.
