% ==========================================================
% Tests for explicit network interception and forwarding
%
% Load in this order:
%   src/tls13_terms.pl
%   src/tls13_roles.pl
%   src/tls13_agreement.pl
%   src/tls13_agreement_state.pl
%   src/tls13_network_intruder.pl
%   this test file
%
% The tests verify packet-state transitions and a complete honest
% handshake relayed through Mallory. Mallory forwards unchanged
% packets or drops them; message modification is not modeled.
% ==========================================================

agreement_trusted_ca(ca).
agreement_server_key_pair(server_pk, server_sk).

% Mallory intercepts ClientHello. It is not deliverable until
% Mallory explicitly forwards it.
test_intruder_intercepts_and_forwards_client_hello :-
    agreement_client_hello(
        run_packet, cr_packet, client_x_packet, ClientHelloMessage
    ),
    agreement_client_hello_packet(
        ClientHelloMessage, SentPacket
    ),
    agreement_intruder_intercepts(SentPacket, InterceptedPacket),
    not agreement_network_delivered_to(
        InterceptedPacket, server, run_packet, ClientHelloMessage
    ),
    agreement_intruder_forwards(
        InterceptedPacket, DeliveredPacket
    ),
    agreement_network_delivered_to(
        DeliveredPacket, server, run_packet, ClientHelloMessage
    ).

% Mallory can drop an intercepted ClientHello. The dropped packet
% cannot be consumed by the server as a delivered packet.
test_intruder_can_drop_client_hello :-
    agreement_client_hello(
        run_drop, cr_drop, client_x_drop, ClientHelloMessage
    ),
    agreement_client_hello_packet(
        ClientHelloMessage, SentPacket
    ),
    agreement_intruder_intercepts(SentPacket, InterceptedPacket),
    agreement_intruder_drops(InterceptedPacket, DroppedPacket),
    not agreement_network_delivered_to(
        DroppedPacket, server, run_drop, ClientHelloMessage
    ).

% Relay the full modeled handshake through Mallory:
% ClientHello -> ServerHello/server flight -> ClientFinished.
% Each packet must be intercepted and forwarded before the
% destination role consumes its payload.
test_intruder_relays_complete_handshake :-
    % ClientHello: client -> Mallory -> server.
    agreement_client_hello(
        run_relay, cr_relay, client_x_relay, ClientHelloMessage
    ),
    agreement_client_hello_packet(
        ClientHelloMessage, ClientHelloSent
    ),
    agreement_intruder_intercepts(
        ClientHelloSent, ClientHelloIntercepted
    ),
    agreement_intruder_forwards(
        ClientHelloIntercepted, ClientHelloDelivered
    ),
    agreement_network_delivered_to(
        ClientHelloDelivered, server, run_relay,
        ReceivedClientHello
    ),

    % Server constructs its flight from the delivered ClientHello.
    agreement_server_create_flight(
        run_relay, ReceivedClientHello,
        sr_relay, server_y_relay,
        server, server_pk, server_sk, ca,
        ServerHello, EncryptedServerFlight, ServerState
    ),

    % Server flight: server -> Mallory -> client.
    agreement_server_flight_packet(
        run_relay, ServerHello, EncryptedServerFlight,
        ServerFlightSent
    ),
    agreement_intruder_intercepts(
        ServerFlightSent, ServerFlightIntercepted
    ),
    agreement_intruder_forwards(
        ServerFlightIntercepted, ServerFlightDelivered
    ),
    agreement_network_delivered_to(
        ServerFlightDelivered, client, run_relay,
        server_flight(ReceivedServerHello, ReceivedEncryptedServerFlight)
    ),

    % Client processes the actual server flight delivered by Mallory.
    agreement_client_process_server_flight(
        ReceivedClientHello,
        ReceivedServerHello, ReceivedEncryptedServerFlight,
        server, server_pk, ca, ClientState
    ),

    % ClientFinished: client -> Mallory -> server.
    agreement_client_finished_packet(
        ClientState, ClientFinishedSent
    ),
    agreement_intruder_intercepts(
        ClientFinishedSent, ClientFinishedIntercepted
    ),
    agreement_intruder_forwards(
        ClientFinishedIntercepted, ClientFinishedDelivered
    ),
    agreement_network_delivered_to(
        ClientFinishedDelivered, server, run_relay,
        client_finished(ReceivedClientFinished)
    ),

    % Server accepts only after the forwarded ClientFinished arrives.
    agreement_server_handshake_initial_state(
        ServerState, WaitingState
    ),
    ExpectedServerEvent =
        server_completed(
            run_relay, cr_relay, sr_relay,
            client_x_relay, server_y_relay,
            server, server_pk, ca
        ),
    agreement_server_handshake_transition(
        WaitingState,
        ReceivedClientFinished,
        CompletedState,
        ExpectedServerEvent
    ),
    CompletedState =
        server_handshake_state(ServerState, handshake_complete).

% Aggregate query.
test_agreement_network_intruder_all :-
    test_intruder_intercepts_and_forwards_client_hello,
    test_intruder_can_drop_client_hello,
    test_intruder_relays_complete_handshake.

?- test_agreement_network_intruder_all.
