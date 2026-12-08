% ==========================================================
% TLS 1.3 role execution and agreement model
%
% Load tls13_terms.pl and tls13_roles.pl before this file.
%
% IMPORTANT:
% - This is a symbolic model, not concrete TLS cryptography.
% - Server CertificateVerify is represented as an abstract
%   public-key signature term.
% - Only the server-side signing predicate uses ServerSK.
%   The client-side verification predicate takes ServerPK only.
% - This is a one-session agreement model, not an injective
%   agreement proof.
% ==========================================================

% ----------------------------------------------------------
% 1. Environment assumptions
% ----------------------------------------------------------
%
% Define these facts in the test/model environment:
%
%   agreement_trusted_ca(CA).
%   agreement_server_key_pair(ServerPK, ServerSK).
%
% The key-pair fact is used by the server-side signing operation.
% The client verifier does not receive or inspect ServerSK.

% ----------------------------------------------------------
% 2. Symbolic CertificateVerify signing and verification
% ----------------------------------------------------------

% Server-side signing operation.
% ServerSK is required to create the signature, but is not
% included in the resulting message term.
agreement_sign_server_transcript(
    Transcript, ServerPK, ServerSK,
    signature(hash(Transcript), ServerPK)
) :-
    agreement_server_key_pair(ServerPK, ServerSK).

% Client-side verification operation.
% This predicate uses only the transcript and public key.
agreement_verify_server_certificate_verify(
    Transcript, ServerPK,
    signature(hash(Transcript), ServerPK)
).

% ----------------------------------------------------------
% 3. ClientHello
% ----------------------------------------------------------

agreement_client_hello(
    RunID, CR, CX,
    client_hello_message(RunID, ClientHello)
) :-
    client_hello(CR, CX, ClientHello).

% ----------------------------------------------------------
% 4. Server receives ClientHello and creates its flight
% ----------------------------------------------------------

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

    server_hello(SR, SY, ServerHello),
    certificate(Server, ServerPK, CA, Certificate),

    server_cert_verify_transcript(
        CR, SR, CX, SY, Server, ServerPK, CA,
        CertificateTranscript
    ),

    % The server signs using its private key.
    agreement_sign_server_transcript(
        CertificateTranscript, ServerPK, ServerSK,
        CertificateVerify
    ),

    % Finished covers the transcript including CertificateVerify.
    ServerTranscript =
        transcript(CertificateTranscript, CertificateVerify),

    server_finished(
        ServerTranscript, ServerHandshakeKey, ServerFinished
    ),

    server_flight(
        Certificate, CertificateVerify, ServerFinished, Flight
    ),
    encrypted_server_flight(
        Flight, ServerHandshakeKey, EncryptedServerFlight
    ).

% ----------------------------------------------------------
% 5. Client receives and validates the server flight
% ----------------------------------------------------------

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

    % Reconstruct the CertificateVerify transcript.
    server_cert_verify_transcript(
        CR, SR, CX, SY, Server, ServerPK, CA,
        CertificateTranscript
    ),

    % Client verifies using ServerPK only; ServerSK is not an
    % argument to this predicate and is not part of client state.
    agreement_verify_server_certificate_verify(
        CertificateTranscript, ServerPK, CertificateVerify
    ),

    % Reconstruct and verify the server Finished.
    ServerTranscript =
        transcript(CertificateTranscript, CertificateVerify),

    server_finished(
        ServerTranscript, ServerHandshakeKey, ExpectedServerFinished
    ),
    ReceivedServerFinished = ExpectedServerFinished,

    % Generate ClientFinished only after server authentication.
    tls13_client_finished(
        ServerTranscript, ReceivedServerFinished,
        ClientHandshakeKey, EncryptedClientFinished
    ),

    ServerFinished = ReceivedServerFinished.

% ----------------------------------------------------------
% 6. Server receives and validates the actual ClientFinished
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

    tls13_client_finished(
        ServerTranscript, ServerFinished,
        ClientHandshakeKey, ExpectedEncryptedClientFinished
    ),
    ReceivedEncryptedClientFinished = ExpectedEncryptedClientFinished.

% ----------------------------------------------------------
% 7. Completion event for the client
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
% 8. Non-injective correspondence check
% ----------------------------------------------------------
%
% This checks parameter agreement for this bounded session.
% It is not an injective agreement proof.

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
% 9. Convenience predicate: one honest message exchange
% ----------------------------------------------------------

agreement_honest_session(
    RunID, CR, SR, CX, SY,
    Server, ServerPK, ServerSK, CA,
    ClientState, ServerState
) :-
    agreement_client_hello(
        RunID, CR, CX, ClientHelloMessage
    ),

    agreement_server_create_flight(
        RunID, ClientHelloMessage,
        SR, SY, Server, ServerPK, ServerSK, CA,
        ServerHello, EncryptedServerFlight, ServerState
    ),

    agreement_client_process_server_flight(
        ClientHelloMessage,
        ServerHello, EncryptedServerFlight,
        Server, ServerPK, CA, ClientState
    ),

    agreement_correspondence(ClientState, ServerState).
