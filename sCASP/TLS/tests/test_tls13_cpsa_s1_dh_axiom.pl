% Tests for tls13_agreement_cpsa_s1_dh_axiom.pl
%
% Load:
%   src/tls13_terms.pl
%   src/tls13_roles.pl
%   src/tls13_agreement_cpsa_s1_dh_axiom.pl
%   this file
%
% The s1_dh_exchange/3 facts below are explicit idealized DH
% assumptions for the test sessions. They are not network messages.

% Session 1 DH axiom.
s1_dh_exchange(
    exp(gen, client_x_s1_1),
    exp(gen, server_y_s1_1),
    dh_secret(s1_session_1)
).

% Session 2 DH axiom.
s1_dh_exchange(
    exp(gen, client_x_s1_i1),
    exp(gen, server_y_s1_i1),
    dh_secret(s1_session_i1)
).

s1_dh_exchange(
    exp(gen, client_x_s1_i2),
    exp(gen, server_y_s1_i2),
    dh_secret(s1_session_i2)
).

% DH interface test: each side uses its own exponent and the
% peer's public share. Neither predicate takes the peer exponent.
test_s1_dh_endpoints_agree :-
    dh_public(client_x_s1_1, ClientDHPublic),
    dh_public(server_y_s1_1, ServerDHPublic),
    s1_dh_client_shared(
        client_x_s1_1, ServerDHPublic, ClientSharedSecret
    ),
    s1_dh_server_shared(
        server_y_s1_1, ClientDHPublic, ServerSharedSecret
    ),
    ClientSharedSecret = ServerSharedSecret,
    ClientSharedSecret = dh_secret(s1_session_1).

% Honest client-to-server exchange with Mallory forwarding all
% three flights unchanged.
test_s1_honest_client_to_server_agreement :-
    s1_client_start(
        client_strand_1, cr_s1_1, client_x_s1_1,
        ClientHello, ClientState
    ),
    s1_intercept(
        s1_packet(client, server, ClientHello, sent),
        InterceptedClientHello
    ),
    s1_forward(InterceptedClientHello, DeliveredClientHelloPacket),
    s1_delivered_to(DeliveredClientHelloPacket, server, ReceivedClientHello),

    s1_server_start(
        server_strand_1, ReceivedClientHello,
        sr_s1_1, server_y_s1_1,
        server, server_pk, privk(server), ca,
        ServerHello, EncryptedServerFlight, ServerState
    ),

    s1_intercept(
        s1_packet(server, client,
                  cat(ServerHello, EncryptedServerFlight), sent),
        InterceptedServerFlight
    ),
    s1_forward(InterceptedServerFlight, DeliveredServerFlightPacket),
    s1_delivered_to(
        DeliveredServerFlightPacket, client,
        cat(ReceivedServerHello, ReceivedEncryptedFlight)
    ),

    s1_client_complete(
        ClientState, ReceivedServerHello, ReceivedEncryptedFlight,
        server, server_pk, ca,
        ClientFinished, ClientEvent
    ),

    s1_intercept(
        s1_packet(client, server, ClientFinished, sent),
        InterceptedClientFinished
    ),
    s1_forward(InterceptedClientFinished, DeliveredClientFinishedPacket),
    s1_delivered_to(
        DeliveredClientFinishedPacket, server, ReceivedClientFinished
    ),

    s1_server_complete(ServerState, ReceivedClientFinished, ServerEvent),
    s1_correspondence(ClientEvent, ServerEvent).

% A different server public share has no matching idealized DH
% exchange fact, so the client cannot derive this session's secret.
test_s1_rejects_unmapped_server_share :-
    dh_public(client_x_s1_1, ClientDHPublic),
    dh_public(server_y_unmapped, UnmappedServerDHPublic),
    ExpectedUnmappedSecret = dh_secret(unmapped_session),
    not s1_dh_client_shared(
        client_x_s1_1, UnmappedServerDHPublic, ExpectedUnmappedSecret
    ),
    ClientDHPublic = exp(gen, client_x_s1_1).

% Correspondence must reject a server event with a different CR.
test_s1_rejects_parameter_mismatch :-
    ClientEvent = client_completed(
        client_local_1, cr_match, sr_match,
        exp(gen, client_share), exp(gen, server_share),
        server, server_pk, ca
    ),
    WrongServerEvent = server_completed(
        server_local_1, cr_different, sr_match,
        exp(gen, client_share), exp(gen, server_share),
        server, server_pk, ca
    ),
    not s1_correspondence(ClientEvent, WrongServerEvent).

% Two distinct role pairs satisfy the bounded two-pair witness.
test_s1_two_run_correspondence_witness :-
    s1_client_start(
        client_strand_i1, cr_s1_i1, client_x_s1_i1,
        ClientHello1, ClientState1
    ),
    s1_server_start(
        server_strand_i1, ClientHello1,
        sr_s1_i1, server_y_s1_i1,
        server, server_pk, privk(server), ca,
        ServerHello1, EncryptedFlight1, ServerState1
    ),
    s1_client_complete(
        ClientState1, ServerHello1, EncryptedFlight1,
        server, server_pk, ca, ClientFinished1, ClientEvent1
    ),
    s1_server_complete(ServerState1, ClientFinished1, ServerEvent1),

    s1_client_start(
        client_strand_i2, cr_s1_i2, client_x_s1_i2,
        ClientHello2, ClientState2
    ),
    s1_server_start(
        server_strand_i2, ClientHello2,
        sr_s1_i2, server_y_s1_i2,
        server, server_pk, privk(server), ca,
        ServerHello2, EncryptedFlight2, ServerState2
    ),
    s1_client_complete(
        ClientState2, ServerHello2, EncryptedFlight2,
        server, server_pk, ca, ClientFinished2, ClientEvent2
    ),
    s1_server_complete(ServerState2, ClientFinished2, ServerEvent2),

    s1_two_pair_witness(
        ClientEvent1, ServerEvent1,
        ClientEvent2, ServerEvent2
    ).

test_tls13_cpsa_s1_all :-
    test_s1_dh_endpoints_agree,
    test_s1_honest_client_to_server_agreement,
    test_s1_rejects_unmapped_server_share,
    test_s1_rejects_parameter_mismatch,
    test_s1_two_run_correspondence_witness.

?- test_tls13_cpsa_s1_all.
