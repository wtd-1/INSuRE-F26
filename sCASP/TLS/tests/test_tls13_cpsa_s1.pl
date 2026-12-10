% Tests for tls13_agreement_cpsa_s1.pl
%
% Load tls13_terms.pl, tls13_roles.pl, then the S1 model.

agreement_trusted_ca(ca).
agreement_server_key_pair(server_pk, privk(server)).

% One independent client strand and one independent server strand.
% Messages pass through Mallory's intercept/forward transitions.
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
    s1_delivered_to(DeliveredClientHelloPacket, server,
                    ReceivedClientHello),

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
    s1_delivered_to(DeliveredServerFlightPacket, client,
                    cat(ReceivedServerHello, ReceivedEncryptedFlight)),

    s1_client_complete(
        ClientState, ReceivedServerHello, ReceivedEncryptedFlight,
        server, server_pk, ca,
        ClientFinished, ClientEvent
    ),

    s1_intercept(
        s1_packet(client, server, ClientFinished, sent),
        InterceptedClientFinished
    ),
    s1_forward(InterceptedClientFinished,
               DeliveredClientFinishedPacket),
    s1_delivered_to(DeliveredClientFinishedPacket, server,
                    ReceivedClientFinished),

    s1_server_complete(
        ServerState, ReceivedClientFinished, ServerEvent
    ),
    s1_correspondence(ClientEvent, ServerEvent).

% Two distinct completed client/server pairs must map to two
% distinct server strands. This is a positive bounded witness.
test_s1_two_run_injective_witness :-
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
    test_s1_honest_client_to_server_agreement,
    test_s1_two_run_injective_witness.

?- test_tls13_cpsa_s1_all.
