% Generic Dolev-Yao construction and packet bridge for the bounded S1 MITM model.
% Load after tls13_intruder.pl and tls13_agreement_cpsa_s1_dh_mitm_packet.pl.
%
% This extension does not modify the existing baseline or special-purpose
% packet model. It adds general symmetric/asymmetric enc/2 construction and
% makes intercepted packet payloads visible to the existing intruder rules.

% Structural extraction from visible packet contents only. This deliberately
% does not decrypt ciphertext or call the baseline extract/2 predicate.
s1_packet_extract(Term, Term).

s1_packet_extract(cat(A, _), Part) :- s1_packet_extract(A, Part).
s1_packet_extract(cat(_, B), Part) :- s1_packet_extract(B, Part).

s1_packet_extract(cat(A, _, _), Part) :- s1_packet_extract(A, Part).
s1_packet_extract(cat(_, B, _), Part) :- s1_packet_extract(B, Part).
s1_packet_extract(cat(_, _, C), Part) :- s1_packet_extract(C, Part).

s1_packet_extract(transcript(A, _), Part) :- s1_packet_extract(A, Part).
s1_packet_extract(transcript(_, B), Part) :- s1_packet_extract(B, Part).

s1_packet_extract(transcript(A, _, _), Part) :- s1_packet_extract(A, Part).
s1_packet_extract(transcript(_, B, _), Part) :- s1_packet_extract(B, Part).
s1_packet_extract(transcript(_, _, C), Part) :- s1_packet_extract(C, Part).

s1_packet_extract(server_flight(A, _, _), Part) :- s1_packet_extract(A, Part).
s1_packet_extract(server_flight(_, B, _), Part) :- s1_packet_extract(B, Part).
s1_packet_extract(server_flight(_, _, C), Part) :- s1_packet_extract(C, Part).

% Packet-scoped Dolev-Yao deduction over two observed handshake packets.
% This lets Mallory combine the ClientHello random with the ServerHello
% random when deriving the handshake traffic key, without making either
% packet a global network_message/1 fact.
intruder_knows_from_packets(
    Packet1, Packet2, Term
) :-
    Packet1 = s1_packet(_, _, Payload1, intercepted),
    s1_packet_extract(Payload1, Term).

intruder_knows_from_packets(
    Packet1, Packet2, Term
) :-
    Packet2 = s1_packet(_, _, Payload2, intercepted),
    s1_packet_extract(Payload2, Term).

% Packet-scoped DH derivation. Mallory must possess one exponent as initial
% knowledge and observe the peer's public share in the intercepted packets.
intruder_knows_from_packets(Packet1, Packet2, dh_secret(X, Y)) :-
    initial_knowledge(mallory, X),
    intruder_knows_from_packets(Packet1, Packet2, exp(gen, Y)).

intruder_knows_from_packets(Packet1, Packet2, dh_secret(X, Y)) :-
    initial_knowledge(mallory, Y),
    intruder_knows_from_packets(Packet1, Packet2, exp(gen, X)).

% Bounded TLS-specific hash construction. Do not add general hash/1,
% hash/2, or hash/4 constructors here: unrestricted recursive hash
% construction causes unbounded term generation during packet deduction.
%
% Mallory may derive the server-handshake traffic key when she knows the
% DH shared secret and can obtain the ClientHello and ServerHello randoms
% from the intercepted packets. This is the key-schedule operation required
% by this bounded S1 MITM scenario; it is not a general hash constructor.
intruder_knows_from_packets(
    Packet1, Packet2,
    hash(SharedSecret, 's hs traffic', CR, SR)
) :-
    intruder_knows_from_packets(Packet1, Packet2, SharedSecret),
    intruder_knows_from_packets(Packet1, Packet2, CR),
    intruder_knows_from_packets(Packet1, Packet2, SR).

% Bounded decryption for the modeled TLS 1.3 server handshake flight.
% This deliberately does not recurse over arbitrary enc/2 terms. The
% ciphertext must be present in the intercepted server packet and its key
% must have the modeled server-handshake traffic-key shape.
intruder_knows_from_packets(Packet1, Packet2, ServerFlight) :-
    Packet2 = s1_packet(_, _, Payload2, intercepted),
    ServerCiphertext = enc(
        ServerFlight,
        hash(SharedSecret, 's hs traffic', CR, SR)
    ),
    s1_packet_extract(Payload2, ServerCiphertext),
    intruder_knows_from_packets(Packet1, Packet2, SharedSecret),
    intruder_knows_from_packets(Packet1, Packet2, CR),
    intruder_knows_from_packets(Packet1, Packet2, SR).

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
knows(mallory, enc(Plaintext, Key)) :-
    knows(mallory, Plaintext),
    knows(mallory, Key).

% Construct an attacker-originated packet from a payload Mallory knows.
% The packet starts in the sent state and must still be intercepted/forwarded
% or delivered by the packet-state rules.
s1_intruder_construct_packet(Sender, Receiver, Payload,
    s1_packet(Sender, Receiver, Payload, sent)) :-
    knows(mallory, Payload).

% Two-leg MITM trace using bounded server-flight decryption and packet-
% scoped construction of the client-facing ciphertext.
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
    intruder_knows_from_packets(
        ClientHelloIntercepted, ServerPacketIntercepted, ServerSecret
    ),
    intruder_knows_from_packets(
        ClientHelloIntercepted, ServerPacketIntercepted, ClientSecret
    ),
    % Packet-scoped deduction decrypts the ciphertext in the intercepted packet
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
