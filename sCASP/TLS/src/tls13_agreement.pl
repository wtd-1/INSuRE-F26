% ==========================================================
% TLS 1.3 role execution and agreement model
%
% Load tls13_terms.pl and tls13_roles.pl before this file.
% This file leaves the existing security model unchanged.
%
% IMPORTANT:
% - This is a symbolic, bounded model, not TLS cryptography.
% - CertificateVerify validation uses an explicit symbolic
%   public/private-key association supplied by the environment.
% - The predicates below model one message exchange. They do
%   NOT, by themselves, prove injective agreement across runs.
% ==========================================================

% ----------------------------------------------------------
% 1. Environment assumptions
% ----------------------------------------------------------
%
% Define these facts in the test/model environment, not here:
%
%   agreement_trusted_ca(CA).
%   agreement_server_key_pair(ServerPK, ServerSK).
%
% The second fact represents the symbolic association between
% a trusted server public key and its signing private key.

% ----------------------------------------------------------
% 2. ClientHello
% ----------------------------------------------------------

agreement_client_hello(RunID, CR, CX,
                       client_hello_message(RunID, ClientHello)) :-
    client_hello(CR, CX, ClientHello).

% ----------------------------------------------------------
% 3. Server receives ClientHello and creates its flight
% ----------------------------------------------------------
%
% The server obtains CR and CX from the received ClientHello.
% It chooses its own SR and SY and constructs its own flight.

agreement_server_create_flight(
    RunID,
    client_hello_message(RunID, ClientHello),
    SR, SY, Server, ServerPK, ServerSK, CA,
    ServerHello, EncryptedServerFlight,
    server_state(RunID, CR, SR, CX, SY,
                 Server, ServerPK, ServerSK, CA,
                 ServerTranscript, ServerFinished)
) :-
    ClientHello = cat(CR, exp(gen, CX)),

    tls13_session_keys(
        CR, SR, CX, SY,
        keys(_, ServerHandshakeKey, _, _)
    ),

    tls13_server_flight(
        CR, SR, CX, SY,
        Server, ServerPK, ServerSK, CA,
        ServerHandshakeKey,
        ServerHello, EncryptedServerFlight,
        ServerTranscript, ServerFinished
    ).

% ----------------------------------------------------------
% 4. Client receives and validates the server flight
% ----------------------------------------------------------
%
% The client derives its keys from its own CR/CX and the
% received SR/SY. It decrypts the actual supplied server
% flight, validates its contents, and then creates its
% ClientFinished message.

agreement_client_process_server_flight(
    client_hello_message(RunID, ClientHello),
    ServerHello,
    EncryptedServerFlight,
    Server, ServerPK, CA,
    client_state(RunID, CR, SR, CX, SY,
                 Server, ServerPK, CA,
                 ServerTranscript, ServerFinished,
                 EncryptedClientFinished)
) :-
    ClientHello = cat(CR, exp(gen, CX)),
    ServerHello = cat(SR, exp(gen, SY)),

    tls13_session_keys(
        CR, SR, CX, SY,
        keys(ClientHandshakeKey, ServerHandshakeKey, _, _)
    ),

    % Decrypt the server flight actually supplied to the client.
    EncryptedServerFlight =
        enc(server_flight(Certificate, CertificateVerify,
                          ReceivedServerFinished),
            ServerHandshakeKey),

    % Validate the certificate against a configured trust anchor.
    agreement_trusted_ca(CA),
    certificate(Server, ServerPK, CA, Certificate),

    % Reconstruct the transcript and check CertificateVerify.
    agreement_server_key_pair(ServerPK, ServerSK),
    server_cert_verify_transcript(
        CR, SR, CX, SY, Server, ServerPK, CA,
        CertificateTranscript
    ),
    server_certificate_verify(
        CertificateTranscript, ServerSK, CertificateVerify
    ),

    % Reconstruct the server Finished transcript and verify
    % the Finished value received inside the encrypted flight.
    server_finished_transcript(
        CR, SR, CX, SY, Server, ServerPK, CA, ServerSK,
        ServerTranscript
    ),
    server_finished(
        ServerTranscript, ServerHandshakeKey, ExpectedServerFinished
    ),
    ReceivedServerFinished = ExpectedServerFinished,

    % Only after successful server authentication does the
    % client construct its own Finished message.
    tls13_client_finished(
        ServerTranscript, ReceivedServerFinished,
        ClientHandshakeKey, EncryptedClientFinished
    ),

    ServerFinished = ReceivedServerFinished.

% ----------------------------------------------------------
% 5. Server receives and validates the actual ClientFinished
% ----------------------------------------------------------

agreement_server_accept_client_finished(
    server_state(RunID, CR, SR, CX, SY,
                 Server, ServerPK, ServerSK, CA,
                 ServerTranscript, ServerFinished),
    ReceivedEncryptedClientFinished,
    server_completed(RunID, CR, SR, CX, SY,
                     Server, ServerPK, CA)
) :-
    tls13_session_keys(
        CR, SR, CX, SY,
        keys(ClientHandshakeKey, _, _, _)
    ),

    % Derive the expected ClientFinished from the server's
    % own session state, then compare it with the received term.
    tls13_client_finished(
        ServerTranscript, ServerFinished,
        ClientHandshakeKey, ExpectedEncryptedClientFinished
    ),
    ReceivedEncryptedClientFinished = ExpectedEncryptedClientFinished.

% ----------------------------------------------------------
% 6. Completion event for the client
% ----------------------------------------------------------

agreement_client_completion(
    client_state(RunID, CR, SR, CX, SY,
                 Server, ServerPK, CA,
                 _ServerTranscript, _ServerFinished,
                 EncryptedClientFinished),
    client_completed(RunID, CR, SR, CX, SY,
                     Server, ServerPK, CA),
    EncryptedClientFinished
).

% ----------------------------------------------------------
% 7. Non-injective correspondence check
% ----------------------------------------------------------
%
% This checks that the client and server completion events
% agree on the listed session parameters. It is ordinary
% agreement only; injectivity requires additional run-uniqueness
% and multi-session reasoning.

agreement_correspondence(ClientState, ServerState) :-
    agreement_client_completion(
        ClientState, ClientEvent, ClientFinished
    ),
    agreement_server_accept_client_finished(
        ServerState, ClientFinished, ServerEvent
    ),
    ClientEvent =
        client_completed(RunID, CR, SR, CX, SY,
                         Server, ServerPK, CA),
    ServerEvent =
        server_completed(RunID, CR, SR, CX, SY,
                         Server, ServerPK, CA).

% ----------------------------------------------------------
% 8. Convenience predicate: one honest message exchange
% ----------------------------------------------------------
%
% This is useful for the initial positive test. The client
% and server roles remain separate predicates, and the
% ClientFinished produced by the client is passed to the server.

agreement_honest_session(
    RunID, CR, SR, CX, SY,
    Server, ServerPK, ServerSK, CA,
    ClientState, ServerState
) :-
    agreement_client_hello(RunID, CR, CX, ClientHelloMessage),

    agreement_server_create_flight(
        RunID, ClientHelloMessage,
        SR, SY, Server, ServerPK, ServerSK, CA,
        ServerHello, EncryptedServerFlight, ServerState
    ),

    agreement_client_process_server_flight(
        ClientHelloMessage,
        ServerHello,
        EncryptedServerFlight,
        Server, ServerPK, CA,
        ClientState
    ),

    agreement_correspondence(ClientState, ServerState).
