% TLS 1.3 server-authenticated CPSA-comparison layer.
%
% Depends on tls13_terms.pl and tls13_roles.pl.
% This file uses a DH abstraction based on public shares:
%   client: local x + received g^y
%   server: local y + received g^x
% Neither role receives the peer's private exponent as an argument.
%
% Local run identifiers are metadata only; they are never included in
% TLS wire messages.
%
% This is a bounded symbolic model, not a full TLS implementation,
% unbounded Dolev-Yao analysis, or proof of CPSA equivalence.

% ------------------------------------------------------------------
% DH and key schedule for independently executing roles
% ------------------------------------------------------------------

% The shared-secret term is canonical in the ordered public shares.
% The intruder has no constructor rule for this opaque DH result.
s1_dh_client_shared(ClientExponent, ServerDHPublic, SharedSecret) :-
    dh_public(ClientExponent, ClientDHPublic),
    dh_public(ServerExponent, ServerDHPublic),
    SharedSecret =
        dh_secret_from_shares(ClientDHPublic, ServerDHPublic).

s1_dh_server_shared(ServerExponent, ClientDHPublic, SharedSecret) :-
    dh_public(ClientExponent, ClientDHPublic),
    dh_public(ServerExponent, ServerDHPublic),
    SharedSecret =
        dh_secret_from_shares(ClientDHPublic, ServerDHPublic).

s1_session_keys_from_secret(CR, SR, SharedSecret,
                            keys(CHK, SHK, CAK, SAK)) :-
    master_secret(SharedSecret, MS),
    client_handshake_key(CR, SR, SharedSecret, CHK),
    server_handshake_key(CR, SR, SharedSecret, SHK),
    client_application_key(CR, SR, MS, CAK),
    server_application_key(CR, SR, MS, SAK).

% Construct the handshake transcript from the actual public shares
% received/sent on the wire. No private exponent is needed here.
s1_server_transcripts(
    CR, SR, ClientDHPublic, ServerDHPublic,
    Server, ServerPK, CA, ServerSK,
    CertTranscript, CertificateVerify, FinishedTranscript
) :-
    ClientHello = cat(CR, ClientDHPublic),
    ServerHello = cat(SR, ServerDHPublic),
    certificate(Server, ServerPK, CA, Certificate),
    CertTranscript =
        transcript(ClientHello, ServerHello, Certificate),
    certificate_verify(CertTranscript, ServerSK, CertificateVerify),
    FinishedTranscript =
        transcript(CertTranscript, CertificateVerify).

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

% Explicit replay creates another sent packet with the same payload.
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
% Independent client and server role starts
% ------------------------------------------------------------------

% ClientRun is local strand identity. ClientHello carries only CR
% and the public DH share g^x.
s1_client_start(ClientRun, CR, ClientExponent, ClientHello,
                s1_client_state(ClientRun, CR, ClientExponent,
                                ClientDHPublic)) :-
    dh_public(ClientExponent, ClientDHPublic),
    ClientHello = cat(CR, ClientDHPublic).

% Server receives only ClientHello's public DH share. ServerExponent
% is local server state and is never sent to the client.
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
    server_finished(FinishedTranscript, ServerHandshakeKey,
                    ServerFinished),
    server_flight(
        Certificate, CertificateVerify, ServerFinished, Flight
    ),
    certificate(Server, ServerPK, CA, Certificate),
    encrypted_server_flight(Flight, ServerHandshakeKey,
                            EncryptedServerFlight).

% ------------------------------------------------------------------
% Client validates the server flight and creates ClientFinished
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

    % Validate the CA-signed server certificate.
    certificate(Server, ServerPK, CA, ExpectedCertificate),
    Certificate = ExpectedCertificate,

    % Validate CertificateVerify using the server identity's private-key
    % symbol as the signing-key term; the client does not possess it.
    ClientHello = cat(CR, ClientDHPublic),
    CertTranscript =
        transcript(ClientHello, ServerHello, Certificate),
    certificate_verify(
        CertTranscript, privk(Server), ExpectedCertificateVerify
    ),
    CertificateVerify = ExpectedCertificateVerify,

    FinishedTranscript =
        transcript(CertTranscript, CertificateVerify),
    server_finished(FinishedTranscript, ServerHandshakeKey,
                    ExpectedServerFinished),
    ServerFinished = ExpectedServerFinished,

    tls13_client_finished(
        FinishedTranscript, ServerFinished,
        ClientHandshakeKey, ClientFinished
    ).

% ------------------------------------------------------------------
% Server validates the received ClientFinished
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
% CPSA-style correspondence and bounded two-run witness
% ------------------------------------------------------------------

% Compare protocol parameters, not local strand identifiers.
s1_correspondence(
    client_completed(_ClientRun, CR, SR, ClientDHPublic,
                     ServerDHPublic, Server, ServerPK, CA),
    server_completed(_ServerRun, CR, SR, ClientDHPublic,
                     ServerDHPublic, Server, ServerPK, CA)
).

% Positive bounded witness only. This checks two supplied pairs;
% it does not quantify over all possible role executions.
s1_two_pair_witness(
    ClientEvent1, ServerEvent1,
    ClientEvent2, ServerEvent2
) :-
    s1_correspondence(ClientEvent1, ServerEvent1),
    s1_correspondence(ClientEvent2, ServerEvent2).
