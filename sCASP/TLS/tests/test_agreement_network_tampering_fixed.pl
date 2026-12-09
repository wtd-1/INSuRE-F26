% ==========================================================
% Tests for bounded network tampering and injection
%
% Load in this order:
%   src/tls13_terms.pl
%   src/tls13_roles.pl
%   src/tls13_agreement.pl
%   src/tls13_agreement_state.pl
%   src/tls13_network_intruder.pl
%   src/tls13_network_tampering.pl
%   this test file
%
% These tests exercise three attacker actions:
% 1. Change the public ClientHello random and observe that the
%    client rejects the resulting server flight because its
%    transcript/session context no longer matches.
% 2. Replace the encrypted server-flight ciphertext with junk and
%    observe that the client rejects it.
% 3. Inject a forged ClientFinished and observe that the server's
%    Finished verification rejects it.
% ==========================================================

agreement_trusted_ca(ca).
agreement_server_key_pair(server_pk, server_sk).

% ----------------------------------------------------------
% Test 1: tampered ClientHello causes transcript disagreement
% ----------------------------------------------------------

test_intruder_modifies_client_hello_random_rejected :-
    agreement_client_hello(
        run_tamper_hello, original_cr, client_x_tamper,
        OriginalClientHello
    ),
    agreement_client_hello_packet(
        OriginalClientHello, SentPacket
    ),
    agreement_intruder_intercepts(
        SentPacket, InterceptedPacket
    ),
    agreement_intruder_modifies_client_hello_random(
        InterceptedPacket, mallory_cr, ModifiedPacket
    ),
    agreement_intruder_forwards_modified(
        ModifiedPacket, DeliveredModifiedPacket
    ),
    agreement_network_delivered_to(
        DeliveredModifiedPacket, server, run_tamper_hello,
        ModifiedClientHello
    ),

    % Server processes the altered ClientHello and builds a flight
    % bound to the altered transcript and derived session keys.
    agreement_server_create_flight(
        run_tamper_hello, ModifiedClientHello,
        sr_tamper, server_y_tamper,
        server, server_pk, server_sk, ca,
        ServerHello, EncryptedServerFlight, _ServerState
    ),

    % The original client still validates against its original
    % ClientHello. CertificateVerify/Finished validation fails.
    not agreement_client_process_server_flight(
        OriginalClientHello,
        ServerHello, EncryptedServerFlight,
        server, server_pk, ca, _ClientState
    ).

% ----------------------------------------------------------
% Test 2: ciphertext replacement is rejected by the client
% ----------------------------------------------------------

test_intruder_replaces_server_ciphertext_rejected :-
    agreement_client_hello(
        run_tamper_cipher, cr_tamper_cipher, client_x_tamper_cipher,
        ClientHello
    ),
    agreement_server_create_flight(
        run_tamper_cipher, ClientHello,
        sr_tamper_cipher, server_y_tamper_cipher,
        server, server_pk, server_sk, ca,
        ServerHello, EncryptedServerFlight, _ServerState
    ),
    agreement_server_flight_packet(
        run_tamper_cipher, ServerHello, EncryptedServerFlight,
        ServerFlightSent
    ),
    agreement_intruder_intercepts(
        ServerFlightSent, ServerFlightIntercepted
    ),
    agreement_intruder_replaces_server_flight_ciphertext(
        ServerFlightIntercepted, ModifiedServerFlight
    ),
    agreement_intruder_forwards_modified(
        ModifiedServerFlight, DeliveredServerFlight
    ),
    agreement_network_delivered_to(
        DeliveredServerFlight, client, run_tamper_cipher,
        server_flight(ReceivedServerHello, ReplacedCiphertext)
    ),
    not agreement_client_process_server_flight(
        ClientHello,
        ReceivedServerHello, ReplacedCiphertext,
        server, server_pk, ca, _ClientState
    ).

% ----------------------------------------------------------
% Test 3: forged ClientFinished injection is rejected by server
% ----------------------------------------------------------

test_intruder_injects_forged_client_finished_rejected_fixed :-
    agreement_client_hello(
        run_inject_finished, cr_inject, client_x_inject,
        ClientHello
    ),
    agreement_server_create_flight(
        run_inject_finished, ClientHello,
        sr_inject, server_y_inject,
        server, server_pk, server_sk, ca,
        _ServerHello, _EncryptedServerFlight, ServerState
    ),
    agreement_server_handshake_initial_state(
        ServerState, WaitingState
    ),
    agreement_intruder_injects_client_finished(
        run_inject_finished,
        enc(forged_client_finished, attacker_key),
        InjectedPacket
    ),
    agreement_network_delivered_to(
        InjectedPacket, server, run_inject_finished,
        client_finished(ReceivedForgedFinished)
    ),
    ExpectedCompletedState =
        server_handshake_state(ServerState, handshake_complete),
    not agreement_server_handshake_transition(
        WaitingState,
        ReceivedForgedFinished,
        ExpectedCompletedState,
        server_completed(
            run_inject_finished, cr_inject, sr_inject,
            client_x_inject, server_y_inject,
            server, server_pk, ca
        )
    ).

% Aggregate query using the corrected forged ClientFinished assertion.
test_agreement_network_tampering_all :-
    test_intruder_modifies_client_hello_random_rejected,
    test_intruder_replaces_server_ciphertext_rejected,
    test_intruder_injects_forged_client_finished_rejected_fixed.

?- test_agreement_network_tampering_all.
