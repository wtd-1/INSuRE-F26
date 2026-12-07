% ==========================================================
% Initial tests for tls13_agreement.pl
%
% Load from the TLS project root, in this order:
%   consult('src/tls13_terms.pl').
%   consult('src/tls13_roles.pl').
%   consult('src/tls13_agreement.pl').
%   consult('tests/test_agreement.pl').
%
% These tests assume the symbolic model's example key pair
% and CA. They are not a proof of injective agreement.
% ==========================================================

% Test environment assumptions.
agreement_trusted_ca(ca).
agreement_server_key_pair(server_pk, server_sk).

% ----------------------------------------------------------
% Test 1: one honest session completes and agrees
% ----------------------------------------------------------

test_agreement_honest :-
    agreement_honest_session(
        run1,
        cr1, sr1, client_x1, server_y1,
        server, server_pk, server_sk, ca,
        ClientState, ServerState
    ),
    agreement_correspondence(ClientState, ServerState).

% ----------------------------------------------------------
% Test 2: the server rejects a modified ClientFinished
% ----------------------------------------------------------

test_agreement_rejects_modified_client_finished :-
    agreement_client_hello(
        run2, cr2, client_x2, ClientHelloMessage
    ),
    agreement_server_create_flight(
        run2, ClientHelloMessage,
        sr2, server_y2, server, server_pk, server_sk, ca,
        _ServerHello, _EncryptedServerFlight, ServerState
    ),
    \+ agreement_server_accept_client_finished(
        ServerState,
        enc(forged_client_finished, client_handshake_key),
        _ServerEvent
    ).

% ----------------------------------------------------------
% Test 3: the client rejects a certificate under an
%         untrusted CA
% ----------------------------------------------------------

test_agreement_rejects_untrusted_ca :-
    agreement_client_hello(
        run3, cr3, client_x3, ClientHelloMessage
    ),
    agreement_server_create_flight(
        run3, ClientHelloMessage,
        sr3, server_y3, server, server_pk, server_sk, ca,
        ServerHello, EncryptedServerFlight, _ServerState
    ),
    \+ agreement_client_process_server_flight(
        ClientHelloMessage,
        ServerHello,
        EncryptedServerFlight,
        server, server_pk, untrusted_ca,
        _ClientState
    ).

% ----------------------------------------------------------
% Test 4: the client rejects a flight whose certificate
%         does not match the expected server public key
% ----------------------------------------------------------

test_agreement_rejects_wrong_server_public_key :-
    agreement_client_hello(
        run4, cr4, client_x4, ClientHelloMessage
    ),
    agreement_server_create_flight(
        run4, ClientHelloMessage,
        sr4, server_y4, server, server_pk, server_sk, ca,
        ServerHello, EncryptedServerFlight, _ServerState
    ),
    \+ agreement_client_process_server_flight(
        ClientHelloMessage,
        ServerHello,
        EncryptedServerFlight,
        server, attacker_pk, ca,
        _ClientState
    ).

% ----------------------------------------------------------
% Test 5: all initial tests
% ----------------------------------------------------------

test_agreement_all :-
    test_agreement_honest,
    test_agreement_rejects_modified_client_finished,
    test_agreement_rejects_untrusted_ca,
    test_agreement_rejects_wrong_server_public_key.
