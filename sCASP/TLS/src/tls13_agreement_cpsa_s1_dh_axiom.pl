% TLS 1.3 server-authenticated CPSA-comparison layer (S1).
%
% Load order:
%   src/tls13_terms.pl
%   src/tls13_roles.pl        (not used for DH in this layer)
%   src/tls13_agreement_cpsa_s1_dh_axiom.pl
%   tests/test_tls13_cpsa_s1_dh_axiom.pl
%
% Local run identifiers are execution metadata only. They are not
% fields in ClientHello, ServerHello, or any other TLS wire message.
%
% DH abstraction:
%   s1_dh_exchange(ClientDHPublic, ServerDHPublic, SharedSecret)
% is an explicit idealized DH relation supplied by the test environment.
% Each endpoint computes its own public share from its own private
% exponent and combines that with the peer's received public share
% through this relation. Neither endpoint receives the peer exponent.
%
% This is NOT a DH equational theory or a proof of computational DH
% security. The exchange facts are trusted abstraction assumptions.
% No intruder constructor for s1_dh_exchange or SharedSecret is defined.
%
% This is a bounded protocol model, not a complete TLS implementation
% or a proof of equivalence with CPSA.

% ------------------------------------------------------------------
% 1. Idealized DH interface for independent endpoints
% ------------------------------------------------------------------

% Client knows ClientExponent and receives ServerDHPublic.
s1_dh_client_shared(ClientExponent, ServerDHPublic, SharedSecret) :-
    dh_public(ClientExponent, ClientDHPublic),
    s1_dh_exchange(ClientDHPublic, ServerDHPublic, SharedSecret).

% Server knows ServerExponent and receives ClientDHPublic.
s1_dh_server_shared(ServerExponent, ClientDHPublic, SharedSecret) :-
    dh_public(ServerExponent, ServerDHPublic),
    s1_dh_exchange(ClientDHPublic, ServerDHPublic, SharedSecret).

s1_session_keys_from_secret(CR, SR, SharedSecret,
                            keys(CHK, SHK, CAK, SAK)) :-
    master_secret(SharedSecret, MS),
    client_handshake_key(CR, SR, SharedSecret, CHK),
    server_handshake_key(CR, SR, SharedSecret, SHK),
    client_application_key(CR, SR, MS, CAK),
    server_application_key(CR, SR, MS, SAK).

% ------------------------------------------------------------------
% 2. Transcript and server-flight construction
% ------------------------------------------------------------------

s1_server_transcripts(
    CR, SR, ClientDHPublic, ServerDHPublic,
    Server, ServerPK, CA, ServerSK,
    CertTranscript, CertificateVerify, FinishedTranscript
) :-
    ClientHello = cat(CR, ClientDHPublic),
    ServerHello = cat(SR, ServerDHPublic),
    certificate(Server, ServerPK, CA, Certificate),
    CertTranscript = transcript(ClientHello, ServerHello, Certificate),
    certificate_verify(CertTranscript, ServerSK, CertificateVerify),
    FinishedTranscript = transcript(CertTranscript, CertificateVerify).

% ------------------------------------------------------------------
% 3. Mallory-controlled packet delivery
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
% 4. Independent client and server role starts
% ------------------------------------------------------------------

% ClientRun is local strand identity. ClientHello contains only CR
% and the public DH share.
s1_client_start(
    ClientRun, CR, ClientExponent, ClientHello,
    s1_client_state(ClientRun, CR, ClientExponent, ClientDHPublic)
) :-
    dh_public(ClientExponent, ClientDHPublic),
    ClientHello = cat(CR, ClientDHPublic).

% Server receives the ClientHello bytes, not ClientRun or ClientExponent.
% ServerExponent remains local to the server role.
s1_server_start(
    ServerRun, ClientHello,
    SR, ServerExponent, Server, ServerPK, ServerSK, CA,
    ServerHello, EncryptedServerFlight,
    s1_server_state(
        ServerRun, CR, SR, ClientDHPublic, ServerDHPublic,
        Server, ServerPK, ServerSK, CA,
        EncryptedServerFlight, FinishedTranscript,
        ServerHandshakeKey, ClientHandshakeKey
    )
) :-
    ClientHello = cat(CR, ClientDHPublic),
    dh_public(ServerExponent, ServerDHPublic),
    s1_dh_server_shared(ServerExponent, ClientDHPublic, SharedSecret),
    s1_session_keys_from_secret(
        CR, SR, SharedSecret,
        keys(ClientHandshakeKey, ServerHandshakeKey, _, _)
    ),
    ServerHello = cat(SR, ServerDHPublic),
    s1_server_transcripts(
        CR, SR, ClientDHPublic, ServerDHPublic,
        Server, ServerPK, CA, ServerSK,
        CertTranscript, CertificateVerify, FinishedTranscript
    ),
    server_finished(FinishedTranscript, ServerHandshakeKey, ServerFinished),
    server_flight(Certificate, CertificateVerify, ServerFinished, Flight),
    certificate(Server, ServerPK, CA, Certificate),
    encrypted_server_flight(Flight, ServerHandshakeKey, EncryptedServerFlight).

% ------------------------------------------------------------------
% 5. Client validates the received server flight and creates Finished
% ------------------------------------------------------------------

s1_client_complete(
    s1_client_state(ClientRun, CR, ClientExponent, ClientDHPublic),
    ServerHello, EncryptedServerFlight,
    Server, ServerPK, CA,
    ClientFinished,
    client_completed(ClientRun, CR, SR, ClientDHPublic,
                     ServerDHPublic, Server, ServerPK, CA)
) :-
    ServerHello = cat(SR, ServerDHPublic),
    s1_dh_client_shared(ClientExponent, ServerDHPublic, SharedSecret),
    s1_session_keys_from_secret(
        CR, SR, SharedSecret,
        keys(ClientHandshakeKey, ServerHandshakeKey, _, _)
    ),
    EncryptedServerFlight =
        enc(server_flight(Certificate, CertificateVerify, ServerFinished),
            ServerHandshakeKey),

    certificate(Server, ServerPK, CA, ExpectedCertificate),
    Certificate = ExpectedCertificate,

    ClientHello = cat(CR, ClientDHPublic),
    CertTranscript = transcript(ClientHello, ServerHello, Certificate),
    certificate_verify(
        CertTranscript, privk(Server), ExpectedCertificateVerify
    ),
    CertificateVerify = ExpectedCertificateVerify,

    FinishedTranscript = transcript(CertTranscript, CertificateVerify),
    server_finished(FinishedTranscript, ServerHandshakeKey,
                    ExpectedServerFinished),
    ServerFinished = ExpectedServerFinished,

    tls13_client_finished(
        FinishedTranscript, ServerFinished,
        ClientHandshakeKey, ClientFinished
    ).

% ------------------------------------------------------------------
% 6. Server validates the received ClientFinished
% ------------------------------------------------------------------

s1_server_complete(
    s1_server_state(
        ServerRun, CR, SR, ClientDHPublic, ServerDHPublic,
        Server, ServerPK, ServerSK, CA,
        EncryptedServerFlight, FinishedTranscript,
        ServerHandshakeKey, ClientHandshakeKey
    ),
    ReceivedClientFinished,
    server_completed(ServerRun, CR, SR, ClientDHPublic,
                     ServerDHPublic, Server, ServerPK, CA)
) :-
    EncryptedServerFlight =
        enc(server_flight(Certificate, CertificateVerify, ServerFinished),
            ServerHandshakeKey),
    certificate(Server, ServerPK, CA, Certificate),
    s1_server_transcripts(
        CR, SR, ClientDHPublic, ServerDHPublic,
        Server, ServerPK, CA, ServerSK,
        CertTranscript, ExpectedCertificateVerify, ExpectedFinishedTranscript
    ),
    CertificateVerify = ExpectedCertificateVerify,
    FinishedTranscript = ExpectedFinishedTranscript,
    server_finished(FinishedTranscript, ServerHandshakeKey,
                    ExpectedServerFinished),
    ServerFinished = ExpectedServerFinished,
    tls13_client_finished(
        FinishedTranscript, ServerFinished,
        ClientHandshakeKey, ExpectedClientFinished
    ),
    ReceivedClientFinished = ExpectedClientFinished.

% ------------------------------------------------------------------
% 7. CPSA-style correspondence
% ------------------------------------------------------------------

% Correspondence compares protocol parameters, not local strand IDs.
s1_correspondence(
    client_completed(_ClientRun, CR, SR, ClientDHPublic,
                     ServerDHPublic, Server, ServerPK, CA),
    server_completed(_ServerRun, CR, SR, ClientDHPublic,
                     ServerDHPublic, Server, ServerPK, CA)
).

% A bounded witness for two supplied client/server pairs. It is not
% universal quantification over all executions and does not itself
% establish injectivity for arbitrary role traces.
s1_two_pair_witness(
    ClientEvent1, ServerEvent1,
    ClientEvent2, ServerEvent2
) :-
    s1_correspondence(ClientEvent1, ServerEvent1),
    s1_correspondence(ClientEvent2, ServerEvent2).
