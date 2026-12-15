-module(asobi_dgram_link_server_tests).
-include_lib("eunit/include/eunit.hrl").

%% The gateway's end of the link, over a real loopback socket: what it greets
%% with, and whom it lets attach.

-define(SECRET, <<"a-shared-secret-from-the-config">>).

server_test_() ->
    {foreach, fun setup/0, fun cleanup/1, [
        {"the greeting names the protocol version", fun greeting_names_the_version/0},
        {"an engine on this version attaches", fun current_engine_attaches/0},
        {"an engine on another version is refused", fun other_version_is_refused/0},
        {"the wrong secret is refused", fun wrong_secret_is_refused/0}
    ]}.

setup() ->
    Saved = {application:get_env(asobi, dgram), application:get_env(asobi, dgram_link_secret)},
    Port = free_port(),
    application:set_env(asobi, dgram, #{link_port => Port}),
    application:set_env(asobi, dgram_link_secret, ?SECRET),
    {ok, Pid} = gen_server:start({local, asobi_dgram_link_server}, asobi_dgram_link_server, [], []),
    {Saved, Pid, Port}.

cleanup({{Dgram, Secret}, Pid, _Port}) ->
    ok = gen_server:stop(Pid),
    restore(dgram, Dgram),
    restore(dgram_link_secret, Secret).

%% --- Tests ---

greeting_names_the_version() ->
    {Socket, <<Version:16/little, _Nonce/binary>>} = connect(),
    ?assertEqual(asobi_dgram_link:version(), Version),
    gen_tcp:close(Socket).

current_engine_attaches() ->
    {Socket, Greeting} = connect(),
    {ok, Answer, _} = asobi_dgram_link:answer(Greeting, ?SECRET),
    ok = gen_tcp:send(Socket, Answer),
    ?assert(eventually(fun asobi_dgram_link_server:connected/0)),
    gen_tcp:close(Socket).

%% What an engine on the next version sends: its own version, signed with the
%% secret both ends hold.
other_version_is_refused() ->
    {Socket, <<_:16, Nonce/binary>>} = connect(),
    Other = asobi_dgram_link:version() + 1,
    Tag = crypto:mac(hmac, sha256, ?SECRET, <<Other:16/little, Nonce/binary>>),
    ok = gen_tcp:send(Socket, <<Other:16/little, Tag/binary>>),
    ?assertEqual({error, closed}, gen_tcp:recv(Socket, 0, 2000)),
    ?assertNot(asobi_dgram_link_server:connected()).

wrong_secret_is_refused() ->
    {Socket, Greeting} = connect(),
    {ok, Answer, _} = asobi_dgram_link:answer(Greeting, <<"the wrong secret">>),
    ok = gen_tcp:send(Socket, Answer),
    ?assertEqual({error, closed}, gen_tcp:recv(Socket, 0, 2000)),
    ?assertNot(asobi_dgram_link_server:connected()).

%% --- Helpers ---

connect() ->
    {ok, Port} = port(),
    {ok, Socket} = gen_tcp:connect({127, 0, 0, 1}, Port, [binary, {active, false}], 2000),
    {ok, Greeting} = gen_tcp:recv(Socket, asobi_dgram_link:greeting_size(), 2000),
    {Socket, Greeting}.

port() ->
    #{link_port := Port} = asobi_dgram_gw_sup:config(),
    {ok, Port}.

free_port() ->
    {ok, L} = gen_tcp:listen(0, [{ip, {127, 0, 0, 1}}]),
    {ok, Port} = inet:port(L),
    ok = gen_tcp:close(L),
    Port.

eventually(F) -> eventually(F, 50).

eventually(_F, 0) ->
    false;
eventually(F, N) ->
    case F() of
        true ->
            true;
        false ->
            timer:sleep(20),
            eventually(F, N - 1)
    end.

restore(Key, undefined) -> application:unset_env(asobi, Key);
restore(Key, {ok, Value}) -> application:set_env(asobi, Key, Value).
