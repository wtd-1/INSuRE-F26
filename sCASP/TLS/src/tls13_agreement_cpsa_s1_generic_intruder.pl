% Generic Dolev-Yao construction and packet bridge for the bounded S1 MITM model.
% Load after tls13_intruder.pl and tls13_agreement_cpsa_s1_dh_mitm_packet.pl.
%
% This extension does not modify the existing baseline or special-purpose
% packet model. It adds general symmetric/asymmetric enc/2 construction and
% makes intercepted packet payloads visible to the existing intruder rules.

% Packet-scoped Dolev-Yao deduction over two observed handshake packets.
% This lets Mallory combine the ClientHello random with the ServerHello
% random when deriving the handshake traffic key, without making either
% packet a global network_message/1 fact.
intruder_knows_from_packets(
    Packet1, Packet2, Term
) :-
    Packet1 = s1_packet(_, _, Payload1, intercepted),
    extract(Payload1, Term).

intruder_knows_from_packets(
    Packet1, Packet2, Term
) :-
    Packet2 = s1_packet(_, _, Payload2, intercepted),
    extract(Payload2, Term).

% Hash construction combines known secrets/labels with values observed in
% either intercepted packet. This models the TLS key-schedule hash inputs.
intruder_knows_from_packets(_Packet1, _Packet2, hash(A)) :-
    intruder_knows(A).

intruder_knows_from_packets(_Packet1, _Packet2, hash(A, B)) :-
    intruder_knows(A),
    intruder_knows(B).

intruder_knows_from_packets(Packet1, Packet2, hash(A, B, C, D)) :-
    intruder_knows(A),
    intruder_knows(B),
    intruder_knows_from_packets(Packet1, Packet2, C),
    intruder_knows_from_packets(Packet1, Packet2, D).

% Contextual decryption: the inverse traffic key may itself be derivable
% only by combining knowledge from both observed packets.
intruder_knows_from_packets(Packet1, Packet2, Term) :-
    intruder_knows_from_packets(Packet1, Packet2, enc(Plaintext, Key)),
    intruder_knows_from_packets(Packet1, Packet2, Key),
    extract(Plaintext, Term).

% Generic encryption from plaintext and key derivable from the observed
% packet pair. The same rule works for any plaintext/key, not just TLS flights.
intruder_constructs_from_packets(
    Packet1, Packet2, Plaintext, Key, enc(Plaintext, Key)
) :-
    intruder_knows_from_packets(Packet1, Packet2, Plaintext),
    intruder_knows_from_packets(Packet1, Packet2, Key).

% Generic Dolev-Yao encryption/signature constructor. Since enc/2 is the
% shared term convention, the key argument determines the operation:
% symmetric traffic-key encryption, public-key encryption, or signing with
% a private key. Mallory cannot forge a server signature without privk(server).
% Explicit encryption constructor. Call with ground plaintext and key.
% Keep this separate from the recursive knows/2 relation.
intruder_constructs_enc(
    Plaintext, Key, enc(Plaintext, Key)
) :-
    intruder_knows(Plaintext),
    intruder_knows(Key).
% Construct an attacker-originated packet from a payload Mallory knows.
% The packet starts in the sent state and must still be intercepted/forwarded
% or delivered by the packet-state rules.
s1_intruder_construct_packet(Sender, Receiver, Payload,
    s1_packet(Sender, Receiver, Payload, sent)) :-
    knows(mallory, Payload).

% Generic two-leg MITM trace. Unlike s1_mitm_reencrypt_server_flight/6,
% this does not invoke a dedicated decrypt/re-encrypt predicate:
%  - packet-scoped extract/2 decrypts when Mallory can derive the traffic key;
%  - packet-scoped construction builds a new ciphertext from the plaintext
%    and client-leg traffic key.
s1_active_mitm_packet_trace_generic(
    ClientState,
    ClientHelloSent,
    ClientHelloIntercepted,
    ClientHelloDelivered,
    ServerPacketSent,
    ServerPacketIntercepted,
    ClientPacketDelivered,
    ServerSecret,
    ClientSecret,
    ServerFlight,
    ClientFacingCiphertext
) :-
    s1_intercept(ClientHelloSent, ClientHelloIntercepted),
    ClientHelloSent = s1_packet(client, server, OriginalClientHello, sent),
    s1_intruder_substitute_client_share(
        OriginalClientHello, mallory_to_server_x, ModifiedClientHello
    ),
    s1_mitm_replace_packet(
        ClientHelloIntercepted, ModifiedClientHello, ClientHelloDelivered
    ),
    s1_delivered_to(ClientHelloDelivered, server, ServerReceivedHello),
    s1_server_start(
        server_run_generic_mitm, ServerReceivedHello,
        sr_mitm, server_y_mitm, server, server_pk, ca,
        ServerHello, ServerCiphertext, _, _
    ),
    ServerPacketSent = s1_packet(
        server, client, cat(ServerHello, ServerCiphertext), sent
    ),
    s1_intercept(ServerPacketSent, ServerPacketIntercepted),
    s1_intruder_substitute_server_share(
        ServerHello, mallory_to_client_y, ClientFacingServerHello
    ),
    ServerSecret = dh_secret(mallory_to_server_x, server_y_mitm),
    ClientSecret = dh_secret(client_x_mitm, mallory_to_client_y),
    intruder_knows(ServerSecret),
    intruder_knows(ClientSecret),
    % Generic extract/2 decrypts the ciphertext in the intercepted packet
    % using the traffic key derived from the server-leg DH secret.
    intruder_knows_from_packets(
        ClientHelloIntercepted, ServerPacketIntercepted, ServerCiphertext
    ),
    intruder_knows_from_packets(
        ClientHelloIntercepted, ServerPacketIntercepted, ServerFlight
    ),
    % The client-facing server traffic key is independently derived from
    % Mallory's client-side DH secret and the observed CR/SR values.
    ClientFacingServerKey =
        hash(ClientSecret, 's hs traffic', cr_mitm, sr_mitm),
    intruder_knows_from_packets(
        ClientHelloIntercepted, ServerPacketIntercepted,
        ClientFacingServerKey
    ),
    % Generic construction creates a new ciphertext for the client leg.
    intruder_constructs_from_packets(
        ClientHelloIntercepted, ServerPacketIntercepted,
        ServerFlight, ClientFacingServerKey, ClientFacingCiphertext
    ),
    s1_mitm_replace_packet(
        ServerPacketIntercepted,
        cat(ClientFacingServerHello, ClientFacingCiphertext),
        ClientPacketDelivered
    ),
    s1_delivered_to(
        ClientPacketDelivered, client,
        cat(DeliveredServerHello, DeliveredCiphertext)
    ),
    DeliveredServerHello = ClientFacingServerHello,
    DeliveredCiphertext = ClientFacingCiphertext,
    ClientState = s1_client_state(
        client_run_generic_mitm, cr_mitm, client_x_mitm,
        exp(gen, client_x_mitm)
    ).

% Generic symmetric decryption operation.
intruder_decrypts_with_key(
    enc(Plaintext, Key), Key, Plaintext
).

% Decrypt an intercepted TLS server flight when Mallory knows the
% server-leg DH secret and can therefore derive the server handshake key.
intruder_decrypts_intercepted_server_flight(
    s1_packet(
        server, client,
        cat(cat(SR, _ServerDHPublic), Ciphertext),
        intercepted
    ),
    CR, SR, SharedSecret, Plaintext
) :-
    intruder_knows(SharedSecret),
    server_handshake_key(CR, SR, SharedSecret, ServerHandshakeKey),
    intruder_decrypts_with_key(
        Ciphertext, ServerHandshakeKey, Plaintext
    ).