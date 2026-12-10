% Regression tests for generic Dolev-Yao encryption/decryption in the
% packet-level S1 MITM model.
%
% Load, in order:
%   tls13_terms.pl
%   tls13_intruder.pl
%   tls13_agreement_cpsa_s1_dh_mitm.pl
%   tls13_agreement_cpsa_s1_dh_mitm_packet.pl
%   tls13_agreement_cpsa_s1_generic_intruder.pl
%   test_tls13_cpsa_s1_dh_mitm_packet.pl
%   this file
%
% The prior packet test file defines all trusted CA/signature facts and
% the 18-test aggregate. This file adds three generic-intruder checks.

test_s1_generic_intruder_decrypts_intercepted_server_flight :-
    s1_client_start(
        client_run_generic_decrypt, cr_mitm, client_x_mitm,
        ClientHello, _ClientState
    ),
    s1_intercept(
        s1_packet(client, server, ClientHello, sent),
        ClientHelloIntercepted
    ),
    s1_intruder_substitute_client_share(
        ClientHello, mallory_to_server_x, ModifiedClientHello
    ),
    s1_server_start(
        server_run_generic_decrypt, ModifiedClientHello,
        sr_mitm, server_y_mitm, server, server_pk, ca,
        ServerHello, ServerCiphertext, _, _
    ),
    s1_intercept(
        s1_packet(server, client, cat(ServerHello, ServerCiphertext), sent),
        ServerPacketIntercepted
    ),
    intruder_knows(dh_secret(mallory_to_server_x, server_y_mitm)),
    intruder_knows_from_packets(
        ClientHelloIntercepted, ServerPacketIntercepted, ServerCiphertext
    ),
    intruder_knows_from_packets(
        ClientHelloIntercepted, ServerPacketIntercepted, ServerFlight
    ),
    ServerCiphertext = enc(ServerFlight, _ServerHandshakeKey).

test_s1_generic_intruder_constructs_ciphertext_for_known_key :-
    intruder_constructs_enc(
        mallory,
        privk(mallory),
        enc(mallory, privk(mallory))
    ).

% Knowing the public server key does not let Mallory create a server
% signature: the generic enc/2 constructor requires the server private key.
test_s1_generic_intruder_cannot_forge_server_signature :-
    not intruder_constructs_enc(
        mallory,
        privk(server),
        enc(mallory, privk(server))
    ).

test_s1_generic_packet_mitm_trace_rejected :-
    s1_client_start(
        client_run_generic_mitm, cr_mitm, client_x_mitm,
        ClientHello, ClientState
    ),
    ClientHelloSent = s1_packet(client, server, ClientHello, sent),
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
    ),
    ClientHelloIntercepted = s1_packet(
        client, server, ClientHello, intercepted
    ),
    ClientHelloDelivered = s1_packet(
        client, server, cat(cr_mitm, exp(gen, mallory_to_server_x)), delivered
    ),
    ServerPacketSent = s1_packet(server, client, _ServerPayload, sent),
    ServerPacketIntercepted = s1_packet(
        server, client, _ServerPayload, intercepted
    ),
    ClientPacketDelivered = s1_packet(
        server, client, _ClientPayload, delivered
    ),
    intruder_knows(ServerSecret),
    intruder_knows(ClientSecret),
    intruder_knows_from_packets(
        ClientHelloIntercepted, ServerPacketIntercepted, ServerFlight
    ),
    intruder_constructs_from_packets(
        ClientHelloIntercepted,
        ServerPacketIntercepted,
        ServerFlight,
        hash(ClientSecret, 's hs traffic', cr_mitm, sr_mitm),
        ClientFacingCiphertext
    ),
    s1_delivered_to(
        ClientPacketDelivered, client,
        cat(ClientFacingServerHello, DeliveredCiphertext)
    ),
    DeliveredCiphertext = ClientFacingCiphertext,
    not s1_client_accepts_flight(
        ClientState, ClientFacingServerHello, ClientFacingCiphertext,
        server, server_pk, ca
    ).

test_tls13_cpsa_s1_generic_intruder_all :-
    test_tls13_cpsa_s1_dh_mitm_packet_all,
    test_s1_generic_intruder_decrypts_intercepted_server_flight,
    test_s1_generic_intruder_constructs_ciphertext_for_known_key,
    test_s1_generic_intruder_cannot_forge_server_signature,
    test_s1_generic_packet_mitm_trace_rejected.

?- test_s1_generic_intruder_constructs_ciphertext_for_known_key.

