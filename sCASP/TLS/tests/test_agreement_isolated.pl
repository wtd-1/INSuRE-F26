% ==========================================================
% Tests for the public-key CertificateVerify abstraction
%
% Load:
%   tls13_terms.pl
%   tls13_roles.pl
%   tls13_agreement.pl
%   this test file
%
% These tests cover one symbolic session. They do NOT prove
% injective agreement or model intruder message scheduling.
% ==========================================================

agreement_trusted_ca(ca).
agreement_server_key_pair(server_pk, server_sk).

% 1. Honest session completes and the role parameters agree.
test_agreement_honest :-
    agreement_honest_session(
        run1,
        cr1, sr1, client_x1, server_y1,
        server, server_pk, server_sk, ca,
        ClientState, ServerState
    ),
    agreement_correspondence(ClientState, ServerState).

% 2. Server rejects a modified ClientFinished.
test_agreement_rejects_modified_client_finished :-
    agreement_client_hello(
        run2, cr2, client_x2, ClientHelloMessage
    ),

    agreement_server_create_flight(
        run2, ClientHelloMessage,
        sr2, server_y2, server, server_pk, server_sk, ca,
        _ServerHello, _EncryptedServerFlight, ServerState
    ),

    % Extract the fully specified server state.
    ServerState =
        server_state(
            run2, cr2, sr2, client_x2, server_y2,
            server, server_pk, _ServerSK, ca,
            _ServerTranscript, _ServerFinished
        ),

    % Derive the actual client handshake key.
    tls13_session_keys(
        cr2, sr2, client_x2, server_y2,
        keys(ClientHandshakeKey, _, _, _)
    ),

    % Use the correct key but an incorrect Finished value.
    ForgedClientFinished =
        enc(forged_client_finished, ClientHandshakeKey),

    % Specify the expected completion event explicitly.
    ExpectedServerEvent =
        server_completed(
            run2, cr2, sr2, client_x2, server_y2,
            server, server_pk, ca
        ),

    % The server must not accept the modified Finished.
    not agreement_server_accept_client_finished(
        ServerState,
        ForgedClientFinished,
        ExpectedServerEvent
    ).

% 3. Client rejects a certificate under an untrusted CA.
test_agreement_rejects_untrusted_ca :-
    agreement_client_hello(
        run3, cr3, client_x3, ClientHelloMessage
    ),
    agreement_server_create_flight(
        run3, ClientHelloMessage,
        sr3, server_y3, server, server_pk, server_sk, ca,
        ServerHello, EncryptedServerFlight, _ServerState
    ),
    not agreement_client_process_server_flight(
        ClientHelloMessage,
        ServerHello, EncryptedServerFlight,
        server, server_pk, untrusted_ca, _ClientState
    ).

% 4. Client rejects a flight for the wrong expected server key.
test_agreement_rejects_wrong_server_public_key :-
    agreement_client_hello(
        run4, cr4, client_x4, ClientHelloMessage
    ),
    agreement_server_create_flight(
        run4, ClientHelloMessage,
        sr4, server_y4, server, server_pk, server_sk, ca,
        ServerHello, EncryptedServerFlight, _ServerState
    ),
    not agreement_client_process_server_flight(
        ClientHelloMessage,
        ServerHello, EncryptedServerFlight,
        server, attacker_pk, ca, _ClientState
    ).

% 5. Client rejects a modified CertificateVerify signature.
test_agreement_rejects_modified_certificate_verify :-
    agreement_client_hello(
        run5, cr5, client_x5, ClientHelloMessage
    ),
    agreement_server_create_flight(
        run5, ClientHelloMessage,
        sr5, server_y5, server, server_pk, server_sk, ca,
        ServerHello,
        enc(server_flight(Certificate, _RealVerify, ServerFinished),
            ServerHandshakeKey),
        _ServerState
    ),
    tls13_session_keys(
        cr5, sr5, client_x5, server_y5,
        keys(_, ServerHandshakeKey, _, _)
    ),
    ModifiedFlight =
        enc(server_flight(
                Certificate,
                signature(hash(forged_transcript), server_pk),
                ServerFinished
            ),
            ServerHandshakeKey
        ),
    not agreement_client_process_server_flight(
        ClientHelloMessage,
        ServerHello, ModifiedFlight,
        server, server_pk, ca, _ClientState
    ).

% 6. Direct check: verifier accepts the matching public-key signature.
test_agreement_public_key_signature_verifies :-
    Transcript = example_transcript,
    Signature = signature(hash(example_transcript), server_pk),
    agreement_verify_server_certificate_verify(
        Transcript, server_pk, Signature
    ).

% Aggregate query.
test_agreement_all :-
    test_agreement_honest,
    test_agreement_rejects_modified_client_finished,
    test_agreement_rejects_untrusted_ca,
    test_agreement_rejects_wrong_server_public_key,
    test_agreement_rejects_modified_certificate_verify,
    test_agreement_public_key_signature_verifies.

?- test_agreement_rejects_modified_client_finished.
