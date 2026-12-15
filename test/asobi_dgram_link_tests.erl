-module(asobi_dgram_link_tests).
-include_lib("eunit/include/eunit.hrl").

%% The engine-to-gateway link's framing and auth. The gateway is the untrusted end
%% of this link, so the engine's decoder is a trust boundary even though both ends
%% are ours - which is what most of these tests are about.

-define(SECRET, <<"a-shared-secret-from-the-config">>).

%% --- Framing ---

register_round_trips_test() ->
    Msg =
        {register, #{
            conn_id => 16#DEADBEEF,
            kup => crypto:strong_rand_bytes(32),
            player_id => ~"01a0115f-547e-714f-829f-408c855ab77b",
            epoch => 7,
            expires_at => 1_785_312_000_000
        }},
    ?assertEqual({ok, Msg}, roundtrip(Msg)).

unregister_round_trips_test() ->
    ?assertEqual({ok, {unregister, 42}}, roundtrip({unregister, 42})).

input_round_trips_test() ->
    ?assertEqual({ok, {input, 1, <<"move payload">>}}, roundtrip({input, 1, <<"move payload">>})).

%% An input body is a game's own move payload and may legitimately be empty, so
%% the decoder must not treat "no bytes left" as a truncated frame.
an_empty_input_body_is_legitimate_test() ->
    ?assertEqual({ok, {input, 1, <<>>}}, roundtrip({input, 1, <<>>})).

%% The length prefix is what lets a reader know when it has a whole frame. A
%% decoder that guessed from content would desynchronise permanently on the first
%% input body that happened to look like a header.
every_frame_declares_its_own_length_test() ->
    Encoded = asobi_dgram_link:encode({unregister, 42}),
    <<Len:32/little, Payload/binary>> = Encoded,
    ?assertEqual(Len, byte_size(Payload)).

%% --- Hostile input ---

%% Total, and never term_to_binary. A decoder calling binary_to_term/1 on socket
%% bytes is the single most exploitable thing an Erlang program can do, and it
%% would be exploitable from the gateway inward exactly when the gateway is the
%% process most likely to be compromised.
decode_is_total_test() ->
    Cases = [
        {"empty", <<>>},
        {"unknown tag", <<99, 0, 0, 0, 0>>},
        {"truncated register", <<1, 0, 0, 0>>},
        {"register with a lying key length", <<1, 0:32, 200, 0, 0>>},
        {"truncated unregister", <<2, 0, 0>>},
        {"trailing junk on unregister", <<2, 0:32, 0, 0>>}
    ],
    [?assertEqual({error, malformed}, asobi_dgram_link:decode(B), Label) || {Label, B} <- Cases],
    [
        ?assertMatch({error, malformed}, asobi_dgram_link:decode(crypto:strong_rand_bytes(N)))
     || N <- lists:seq(0, 3)
    ].

%% An external term would decode to an atom or a fun. Assert the shape the
%% decoder accepts is the shape the encoder produces and nothing wider.
an_erlang_term_is_not_a_frame_test() ->
    ?assertEqual({error, malformed}, asobi_dgram_link:decode(term_to_binary({register, #{}}))).

%% --- Auth ---

%% A bare secret comparison would be replayable by anyone who watched one
%% connect. Signing a nonce the gateway chose is not.
the_answer_is_bound_to_the_nonce_test() ->
    {ok, A, _} = answer(nonce(), ?SECRET),
    {ok, B, _} = answer(nonce(), ?SECRET),
    ?assertNotEqual(A, B).

a_matching_answer_is_accepted_test() ->
    Nonce = nonce(),
    {ok, Answer, _} = answer(Nonce, ?SECRET),
    ?assertEqual(
        {ok, <<"framed">>},
        asobi_dgram_link:check_answer(<<Answer/binary, "framed">>, Nonce, ?SECRET)
    ).

the_wrong_secret_is_refused_test() ->
    Nonce = nonce(),
    {ok, Answer, _} = answer(Nonce, <<"another secret">>),
    ?assertEqual({error, bad_auth}, asobi_dgram_link:check_answer(Answer, Nonce, ?SECRET)).

%% The engine answers whatever the gateway's version, so the gateway learns about
%% a skew too; the engine is told the gateway's version and refuses the link
%% itself.
the_engine_answers_any_version_and_names_it_test() ->
    Other = asobi_dgram_link:version() + 1,
    Greeting = <<Other:16/little, (nonce())/binary>>,
    ?assertMatch({ok, <<_:34/binary>>, Other}, asobi_dgram_link:answer(Greeting, ?SECRET)).

%% What an engine on another version really sends: its own version, signed.
the_gateway_names_an_engine_on_another_version_test() ->
    Nonce = nonce(),
    Other = asobi_dgram_link:version() + 1,
    ?assertEqual(
        {error, {version_mismatch, Other}},
        asobi_dgram_link:check_answer(other_answer(Other, Nonce, ?SECRET), Nonce, ?SECRET)
    ).

%% The tag is checked before the version, so a peer without the secret cannot
%% make the gateway blame the images.
a_mismatch_without_the_secret_is_bad_auth_test() ->
    Nonce = nonce(),
    Other = asobi_dgram_link:version() + 1,
    ?assertEqual(
        {error, bad_auth},
        asobi_dgram_link:check_answer(other_answer(Other, Nonce, <<"no">>), Nonce, ?SECRET)
    ).

%% 0.1's tag signed the nonce alone. One of those is refused, not mistaken for
%% this version's.
an_unversioned_tag_is_refused_test() ->
    Nonce = nonce(),
    V = asobi_dgram_link:version(),
    Old = crypto:mac(hmac, sha256, ?SECRET, Nonce),
    ?assertEqual(
        {error, bad_auth},
        asobi_dgram_link:check_answer(<<V:16/little, Old/binary>>, Nonce, ?SECRET)
    ).

a_short_greeting_or_answer_is_refused_test() ->
    ?assertEqual({error, malformed}, asobi_dgram_link:answer(<<1:16/little, 0:64>>, ?SECRET)),
    ?assertEqual(
        {error, short_auth}, asobi_dgram_link:check_answer(<<1:16/little, 0:64>>, nonce(), ?SECRET)
    ).

%% --- Golden bytes ---
%%
%% If one of these fails, the byte layout changed. That is a breaking (`!`)
%% release AND a bump of asobi_dgram_link:version/0, or a skewed engine and
%% gateway will misread each other. Update the bytes only together with both.

link_frames_are_unchanged_test() ->
    Register =
        {register, #{
            conn_id => 1, kup => <<"k">>, player_id => <<"p">>, epoch => 2, expires_at => 3
        }},
    ?assertEqual(
        <<20:32/little, 1, 1:32/little, 1, "k", 1:16/little, "p", 2:16/little, 3:64/little>>,
        asobi_dgram_link:encode(Register)
    ),
    ?assertEqual(<<5:32/little, 2, 7:32/little>>, asobi_dgram_link:encode({unregister, 7})),
    ?assertEqual(
        <<7:32/little, 3, 7:32/little, "in">>, asobi_dgram_link:encode({input, 7, <<"in">>})
    ),
    ?assertEqual(
        <<12:32/little, 4, 2:16/little, 1:32/little, 2:32/little, "b">>,
        asobi_dgram_link:encode({pose, <<"b">>, [1, 2]})
    ).

%% The envelope is frozen for every version, not only this one: it is what lets
%% two versions name each other instead of misreading each other.
the_handshake_envelope_is_frozen_test() ->
    Nonce = <<0:128>>,
    V = asobi_dgram_link:version(),
    ?assertEqual(18, asobi_dgram_link:greeting_size()),
    ?assertEqual(<<V:16/little, Nonce/binary>>, asobi_dgram_link:greeting(Nonce)),
    {ok, Answer, V} = asobi_dgram_link:answer(asobi_dgram_link:greeting(Nonce), ?SECRET),
    ?assertEqual(other_answer(V, Nonce, ?SECRET), Answer).

the_link_version_is_unchanged_test() ->
    ?assertEqual(1, asobi_dgram_link:version()).

%% --- Helpers ---

nonce() -> crypto:strong_rand_bytes(16).

answer(Nonce, Secret) ->
    Greeting = asobi_dgram_link:greeting(Nonce),
    ?assertEqual(asobi_dgram_link:greeting_size(), byte_size(Greeting)),
    asobi_dgram_link:answer(Greeting, Secret).

%% An answer built by hand, the way an engine on version V builds it.
other_answer(V, Nonce, Secret) ->
    <<V:16/little, (crypto:mac(hmac, sha256, Secret, <<V:16/little, Nonce/binary>>))/binary>>.

roundtrip(Msg) ->
    <<Len:32/little, Payload/binary>> = asobi_dgram_link:encode(Msg),
    ?assertEqual(Len, byte_size(Payload)),
    asobi_dgram_link:decode(Payload).
