-module(asobi_dgram_link).
-moduledoc """
The wire between the engine and the gateway, and its framing.

Pure: `encode/1` and `decode/1` over a length-prefixed frame, plus the
authentication both ends do on connect. The processes that carry it live in
`asobi_dgram_link_client` (engine side) and `asobi_dgram_link_server` (gateway
side); everything worth arguing about is here and testable without a socket.

## Why this is not distributed Erlang

Two BEAM nodes on one box is exactly what dist is for, and it is the wrong answer
here. Dist is all-or-nothing: a node that can reach another can call any function
in it. Handing that to the process that parses packets from the internet gives
back most of what the two-role split was for - the engine's Lua sandbox and its
database credentials would be one `rpc:call` away from whatever compromises the
gateway.

The realistic risk is a crash or a resource exhaustion rather than remote code
execution, because the parser is Erlang binary matching and BEAM does not hand
out arbitrary execution from a malformed binary. So this is defence in depth
rather than a response to a known hole. It costs three message types and a length
prefix, which is cheap enough that the argument for dist is convenience alone.

## Four messages, and no more

    engine -> gateway   register    a minted binding
    engine -> gateway   unregister  a revocation, on session death
    engine -> gateway   pose        one shared body plus who it goes to
    gateway -> engine   input       a verified uplink payload

`pose` travels over TCP, which looks like it defeats the point until you notice
which hop it is: engine to gateway on loopback, where there is no loss to
head-of-line-block on. The hop that matters is gateway to client, and that one is
a datagram. The engine hands over **one** shared body and a list of `conn_id`s,
so the O(N) fan-out happens where the socket is and the body is encoded once
(ADR 0012, decision 14).

Nothing else crosses. The gateway cannot ask the engine for anything, cannot name
a module or a function, and cannot address a process. `input` carries a `conn_id`
and opaque bytes, and the engine resolves the player itself - so a compromised
gateway can at most submit input as a player whose `conn_id` it already holds,
which is the same thing that player could do with their own key.

## The engine connects out

The gateway listens, the engine dials. That way the gateway needs no knowledge of
where the engine is, and a self-hoster's compose file has one address in it. The
engine authenticates with a shared secret from config; the gateway never
authenticates to the engine, because it never asks for anything.

## Both ends say which protocol they speak

    gateway -> engine   greeting    Version:16, Nonce:16 bytes
    engine -> gateway   answer      Version:16, HMAC(Secret, Version, Nonce)

The engine and the gateway run in separate images, and nothing else stops them
carrying different versions of this package. Without a version in the exchange a
skewed pair authenticated and then misread each other's frames, which showed up
only as `link_error` telemetry.

The engine always answers, with its own version, and then each end compares the
two. So both ends see a skew, and both log `dgram_link_version_mismatch`. The
version is inside the signed bytes, and the gateway checks the tag before it
looks at the version, so only a peer holding the secret can make it say so.

`version/0` changes whenever the byte layout of this module or of `asobi_dgram`
changes. Both cross between the two images: the engine encodes the pose bodies
the gateway frames and sends, so a skew in either is a skewed pair.

**The envelope itself never changes**: an 18-byte greeting and a 34-byte answer,
each starting with `Version:16/little`. Every version reads those two the same
way, which is what lets a peer on another version be named rather than
misread.
""".

-export([encode/1, decode/1, max_frame/0]).
-export([version/0, greeting/1, greeting_size/0, answer/2, check_answer/3]).
-export_type([message/0]).

-define(VERSION, 1).
-define(NONCE_BYTES, 16).
-define(TAG_BYTES, 32).

%% Bounded well below anything that could arrive: a register is a fixed handful
%% of fields and an input is a game's own move payload. A larger frame is a bug
%% or an attempt, and either way it is refused before allocation.
-define(MAX_FRAME, 65_535).

-doc "One of the four link messages: `register`, `unregister` and `pose` from the engine, `input` from the gateway.".
-type message() ::
    {register, #{
        conn_id := non_neg_integer(),
        kup := binary(),
        player_id := binary(),
        epoch := 0..65535,
        expires_at := integer()
    }}
    | {unregister, non_neg_integer()}
    | {input, non_neg_integer(), binary()}
    | {pose, binary(), [non_neg_integer()]}.

-doc """
Frames one message: `Len:32, Payload`.

`term_to_binary/1` is deliberately NOT used. Both ends are ours, so it would
work, and it would also mean a decoder calling `binary_to_term/1` on bytes from a
socket - which is the single most exploitable thing an Erlang program can do, and
would be exploitable from the gateway inward exactly when the gateway is the
process most likely to be compromised.

```erlang
1> asobi_dgram_link:encode({unregister, 7}).
<<5,0,0,0,2,7,0,0,0>>
```
""".
-spec encode(message()) -> binary().
encode(
    {register, #{
        conn_id := ConnId,
        kup := KUp,
        player_id := PlayerId,
        epoch := Epoch,
        expires_at := ExpiresAt
    }}
) ->
    frame(
        <<1:8, ConnId:32/little, (byte_size(KUp)):8, KUp/binary, (byte_size(PlayerId)):16/little,
            PlayerId/binary, Epoch:16/little, ExpiresAt:64/signed-little>>
    );
encode({unregister, ConnId}) ->
    frame(<<2:8, ConnId:32/little>>);
encode({input, ConnId, Body}) ->
    frame(<<3:8, ConnId:32/little, Body/binary>>);
encode({pose, SharedBody, ConnIds}) ->
    Ids = <<<<C:32/little>> || C <- ConnIds>>,
    frame(<<4:8, (length(ConnIds)):16/little, Ids/binary, SharedBody/binary>>).

-doc """
Decodes one complete frame's payload, without its length prefix.

Total: anything it does not recognise is `{error, malformed}` rather than a
raise. The gateway is the untrusted end of this link, so the engine's decoder is
a trust boundary even though both ends are ours.

```erlang
1> asobi_dgram_link:decode(<<2, 7:32/little>>).
{ok,{unregister,7}}
2> asobi_dgram_link:decode(<<"junk">>).
{error,malformed}
```
""".
-spec decode(binary()) -> {ok, message()} | {error, atom()}.
decode(
    <<1:8, ConnId:32/little, KLen:8, KUp:KLen/binary, PLen:16/little, PlayerId:PLen/binary,
        Epoch:16/little, ExpiresAt:64/signed-little>>
) ->
    {ok,
        {register, #{
            conn_id => ConnId,
            kup => KUp,
            player_id => PlayerId,
            epoch => Epoch,
            expires_at => ExpiresAt
        }}};
decode(<<2:8, ConnId:32/little>>) ->
    {ok, {unregister, ConnId}};
decode(<<3:8, ConnId:32/little, Body/binary>>) ->
    {ok, {input, ConnId, Body}};
decode(<<4:8, Count:16/little, Rest/binary>>) ->
    IdBytes = Count * 4,
    case Rest of
        <<Ids:IdBytes/binary, SharedBody/binary>> ->
            {ok, {pose, SharedBody, [C || <<C:32/little>> <= Ids]}};
        _ ->
            {error, malformed}
    end;
decode(_) ->
    {error, malformed}.

-doc "The protocol this end speaks. Bumped with every byte-layout change to the link or `asobi_dgram`.".
-spec version() -> pos_integer().
version() -> ?VERSION.

-doc """
What the gateway sends first: its version and a nonce it chose.

The engine signs the nonce, so a tag seen on one connect cannot be replayed on
the next.
""".
-spec greeting(<<_:128>>) -> binary().
greeting(<<_:?NONCE_BYTES/binary>> = Nonce) ->
    <<?VERSION:16/little, Nonce/binary>>.

-doc """
The bytes the engine reads before it answers. Fixed for every version.

```erlang
1> asobi_dgram_link:greeting_size().
18
```
""".
-spec greeting_size() -> pos_integer().
greeting_size() -> 2 + ?NONCE_BYTES.

-doc """
The engine's answer to a greeting, and the gateway's version.

Answered whatever the gateway's version is, so the gateway learns about a skew
too. The caller sends the answer and then refuses the link itself if the
versions differ.
""".
-spec answer(binary(), binary()) -> {ok, binary(), non_neg_integer()} | {error, malformed}.
answer(<<Theirs:16/little, Nonce:?NONCE_BYTES/binary>>, Secret) ->
    {ok, <<?VERSION:16/little, (tag(?VERSION, Nonce, Secret))/binary>>, Theirs};
answer(_, _Secret) ->
    {error, malformed}.

-doc """
Checks the engine's answer to the nonce this gateway sent.

The tag is checked over the version the engine claims, before the version is
compared, so a version mismatch is only ever reported for a peer that holds the
secret. Returns whatever followed the answer in the same read, which is already
framed traffic. The answer must arrive whole: a peer that sends less is not the
peer this link is for.
""".
-spec check_answer(binary(), binary(), binary()) ->
    {ok, binary()}
    | {error, {version_mismatch, non_neg_integer()} | bad_auth | short_auth}.
check_answer(<<Theirs:16/little, Tag:?TAG_BYTES/binary, Rest/binary>>, Nonce, Secret) ->
    case {crypto:hash_equals(tag(Theirs, Nonce, Secret), Tag), Theirs} of
        {false, _} -> {error, bad_auth};
        {true, ?VERSION} -> {ok, Rest};
        {true, _} -> {error, {version_mismatch, Theirs}}
    end;
check_answer(_, _Nonce, _Secret) ->
    {error, short_auth}.

-doc """
The largest frame either end will read.

```erlang
1> asobi_dgram_link:max_frame().
65535
```
""".
-spec max_frame() -> pos_integer().
max_frame() -> ?MAX_FRAME.

%% --- Internal ---

frame(Payload) -> <<(byte_size(Payload)):32/little, Payload/binary>>.

%% The version is signed with the nonce, so an answer cannot be relabelled.
tag(Version, Nonce, Secret) ->
    <<Tag:?TAG_BYTES/binary>> = crypto:mac(
        hmac, sha256, Secret, <<Version:16/little, Nonce/binary>>
    ),
    Tag.
