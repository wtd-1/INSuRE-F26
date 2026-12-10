% TLS 1.3 server-authenticated CPSA-comparison layer.
%
% Depends on tls13_terms.pl and tls13_roles.pl.
% Local run identifiers are metadata only; they are never included in
% any TLS wire message.
%
% This is a bounded symbolic role/network model. It is not a full
% unbounded Dolev-Yao implementation or a proof of CPSA equivalence.

% ------------------------------------------------------------------
% Network packets and Mallory's bounded control over delivery
% ------------------------------------------------------------------

s1_packet(Sender, Receiver, Payload, sent).

s1_intercept(
    s1_packet(Sender, Receiver, Payload, sent),
    s1_packet(Sender, Receiver, Payload, intercepted)
).

s1_forward(
    s1_packet(Sender, Receiver, Payload, intercepted),
    s1_packet(Sender, Receiver, Payload, delivered)
).

s1_drop(
    s1_packet(Sender, Receiver, Payload, intercepted),
    s1_packet(Sender, Receiver, Payload, dropped)
).

% Replay is explicit: it creates another sent packet with the same
% sender, receiver and payload. No packet metadata is a TLS field.
s1_replay(
    s1_packet(Sender, Receiver, Payload, delivered),
    s1_packet(Sender, Receiver, Payload, sent)
).

s1_delivered_to(
    s1_packet(_, Receiver, Payload, delivered),
    Receiver,
    Payload
).

% ------------------------------------------------------------------
% Client and server role starts
% ------------------------------------------------------------------

% ClientHello contains only the TLS values CR and g^CX.
% ClientRun is local strand identity and is not sent.
s1_client_start(ClientRun, CR, CX, ClientHello,
                s1_client_state(ClientRun, CR, CX)) :-
    client_hello(CR, CX, ClientHello).

% The server independently receives a ClientHello and creates its
% flight. ServerRun is local strand identity, not a wire field.
s1_server_start(
    ServerRun, ClientHello,
    SR, SY, Server, ServerPK, ServerSK, CA,
    ServerHello, EncryptedServerFlight,
    s1_server_state(ServerRun, CR, SR, CX, SY,
                    Server, ServerPK, ServerSK, CA,
                    ServerHello, EncryptedServerFlight,
                    ServerTranscript, ServerFinished,
                    ClientHandshakeKey)
) :-
    ClientHello = cat(CR, exp(gen, CX)),
    tls13_session_keys(
        CR, SR, CX, SY,
        keys(ClientHandshakeKey, ServerHandshakeKey, _, _)
    ),
    tls13_server_flight(
        CR, SR, CX, SY,
        Server, ServerPK, ServerSK, CA,
        ServerHandshakeKey, ServerHello, EncryptedServerFlight,
        ServerTranscript, ServerFinished
    ).

% ------------------------------------------------------------------
% Client validates the server flight and creates ClientFinished
% ------------------------------------------------------------------

s1_client_complete(
    s1_client_state(ClientRun, CR, CX),
    ServerHello, EncryptedServerFlight,
    Server, ServerPK, CA,
    ClientFinished,
    client_completed(ClientRun, CR, SR, CX, SY,
                     Server, ServerPK, CA)
) :-
    ServerHello = cat(SR, exp(gen, SY)),
    tls13_session_keys(
        CR, SR, CX, SY,
        keys(ClientHandshakeKey, ServerHandshakeKey, _, _)
    ),
    EncryptedServerFlight =
        enc(server_flight(Certificate, CertificateVerify, ServerFinished),
            ServerHandshakeKey),

    % Validate the CA-signed certificate against the configured
    % server identity and public key.
    certificate(Server, ServerPK, CA, Certificate),
    Certificate =
        cat(Server, ServerPK,
            enc(hash(Server, ServerPK), privk(CA))),

    % Validate CertificateVerify using the symbolic signature term.
    server_cert_verify_transcript(
        CR, SR, CX, SY, Server, ServerPK, CA, CertTranscript
    ),
    CertificateVerify = enc(hash(CertTranscript), privk(Server)),

    % Validate server Finished against the handshake transcript.
    server_finished_transcript(
        CR, SR, CX, SY, Server, ServerPK, CA, privk(Server),
        FinishedTranscript
    ),
    server_finished(FinishedTranscript, ServerHandshakeKey,
                    ServerFinished),

    % ClientFinished is the client's first authenticated handshake
    % message in server-authenticated TLS.
    tls13_client_finished(
        FinishedTranscript, ServerFinished,
        ClientHandshakeKey, ClientFinished
    ).

% ------------------------------------------------------------------
% Server validates the received ClientFinished
% ------------------------------------------------------------------

s1_server_complete(
    s1_server_state(ServerRun, CR, SR, CX, SY,
                    Server, ServerPK, ServerSK, CA,
                    ServerHello, EncryptedServerFlight,
                    ServerTranscript, ServerFinished,
                    ClientHandshakeKey),
    ReceivedClientFinished,
    server_completed(ServerRun, CR, SR, CX, SY,
                     Server, ServerPK, CA)
) :-
    ServerHello = cat(SR, exp(gen, SY)),
    EncryptedServerFlight =
        enc(server_flight(Certificate, CertificateVerify, ServerFinished),
            ServerHandshakeKey),
    certificate(Server, ServerPK, CA, Certificate),
    server_cert_verify_transcript(
        CR, SR, CX, SY, Server, ServerPK, CA, CertTranscript
    ),
    CertificateVerify = enc(hash(CertTranscript), ServerSK),
    server_finished_transcript(
        CR, SR, CX, SY, Server, ServerPK, CA, ServerSK,
        FinishedTranscript
    ),
    tls13_session_keys(
        CR, SR, CX, SY,
        keys(ClientHandshakeKey, ServerHandshakeKey, _, _)
    ),
    server_finished(FinishedTranscript, ServerHandshakeKey,
                    ServerFinished),
    tls13_client_finished(
        FinishedTranscript, ServerFinished,
        ClientHandshakeKey, ExpectedClientFinished
    ),
    ReceivedClientFinished = ExpectedClientFinished.

% ------------------------------------------------------------------
% CPSA-style correspondence witness
% ------------------------------------------------------------------

% The run IDs are local identities. Agreement is checked on the
% protocol parameters, not by matching a transmitted RunID.
s1_correspondence(
    client_completed(ClientRun, CR, SR, CX, SY, Server, ServerPK, CA),
    server_completed(ServerRun, CR, SR, CX, SY, Server, ServerPK, CA)
) :-
    ClientRun \= ServerRun.

% Bounded two-pair correspondence witness. The test supplies distinct
% ground client/server strand identifiers. This is not a universal
% injectivity theorem over arbitrary executions.
s1_two_pair_witness(
    ClientEvent1, ServerEvent1,
    ClientEvent2, ServerEvent2
) :-
    s1_correspondence(ClientEvent1, ServerEvent1),
    s1_correspondence(ClientEvent2, ServerEvent2).
