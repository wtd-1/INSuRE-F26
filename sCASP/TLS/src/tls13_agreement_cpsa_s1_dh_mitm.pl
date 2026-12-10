% Revised TLS 1.3 server-authenticated CPSA S1 comparison layer.
% Authentication uses explicit environment authorization facts.
% This remains an abstract symbolic model, not concrete cryptography.

% ------------------------------------------------------------------
% 1. Endpoint DH derivation
% ------------------------------------------------------------------

% Endpoint DH derivation. Each role combines its own private exponent
% with the peer's public share. Both endpoint rules yield the same opaque
% term dh_secret(ClientExponent, ServerExponent), matching tls13_terms.pl
% and the DH deduction rules in tls13_intruder.pl.
%
% The peer exponent is only a symbolic label recovered by matching the
% public-share constructor; it is not thereby added to intruder knowledge.

s1_dh_client_shared(ClientExponent, ServerDHPublic, SharedSecret) :-
    dh_public(ClientExponent, _ClientDHPublic),
    ServerDHPublic = exp(gen, ServerExponent),
    dh_shared(ClientExponent, ServerExponent, SharedSecret).

s1_dh_server_shared(ServerExponent, ClientDHPublic, SharedSecret) :-
    dh_public(ServerExponent, _ServerDHPublic),
    ClientDHPublic = exp(gen, ClientExponent),
    dh_shared(ClientExponent, ServerExponent, SharedSecret).

s1_session_keys_from_secret(CR, SR, SharedSecret,
                            keys(CHK, SHK, CAK, SAK)) :-
    master_secret(SharedSecret, MS),
    client_handshake_key(CR, SR, SharedSecret, CHK),
    server_handshake_key(CR, SR, SharedSecret, SHK),
    client_application_key(CR, SR, MS, CAK),
    server_application_key(CR, SR, MS, SAK).

% ------------------------------------------------------------------
% 2. Explicit authentication authorization boundary
%
% Environment facts required:
%   s1_trusted_ca(CA).
%   s1_ca_issued_certificate(CA, Server, ServerPK, CertificateToken).
%   s1_authorized_signature(Server, ServerPK, CR, SR,
%       ClientDHPublic, ServerDHPublic, CertificateToken, SignatureToken).
%
% Tokens are opaque constants in the environment. There is deliberately
% no general rule that lets Mallory create either authorization fact.
% The signature authorization tuple binds the signature to the complete
% modeled handshake context and the CA-issued certificate token.
% ------------------------------------------------------------------

s1_obtain_server_certificate(CA, Server, ServerPK, Certificate) :-
    s1_ca_issued_certificate(CA, Server, ServerPK, Certificate).

s1_sign_server_transcript(
    CR, SR, ClientDHPublic, ServerDHPublic,
    Server, ServerPK, Certificate, CertificateVerify
) :-
    s1_authorized_signature(
        Server, ServerPK, CR, SR,
        ClientDHPublic, ServerDHPublic, Certificate, CertificateVerify
    ).

s1_verify_server_transcript(
    CR, SR, ClientDHPublic, ServerDHPublic,
    Server, ServerPK, Certificate, CertificateVerify
) :-
    s1_authorized_signature(
        Server, ServerPK, CR, SR,
        ClientDHPublic, ServerDHPublic, Certificate, CertificateVerify
    ).

s1_server_transcripts(
    CR, SR, ClientDHPublic, ServerDHPublic,
    Server, ServerPK, CA,
    Certificate, CertificateVerify, FinishedTranscript
) :-
    s1_obtain_server_certificate(CA, Server, ServerPK, Certificate),
    s1_sign_server_transcript(
        CR, SR, ClientDHPublic, ServerDHPublic,
        Server, ServerPK, Certificate, CertificateVerify
    ),
    FinishedTranscript =
        transcript(cat(CR, ClientDHPublic),
                   cat(SR, ServerDHPublic),
                   Certificate,
                   CertificateVerify).

% ------------------------------------------------------------------
% 3. Mallory-controlled packet transitions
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
    s1_packet(_, Receiver, Payload, delivered), Receiver, Payload
).

% ------------------------------------------------------------------
% 4. Independent client and server role executions
% ------------------------------------------------------------------

s1_client_start(
    ClientRun, CR, ClientExponent, ClientHello,
    s1_client_state(ClientRun, CR, ClientExponent, ClientDHPublic)
) :-
    dh_public(ClientExponent, ClientDHPublic),
    ClientHello = cat(CR, ClientDHPublic).

s1_server_start(
    ServerRun, ClientHello,
    SR, ServerExponent, Server, ServerPK, CA,
    ServerHello, EncryptedServerFlight, ServerState, ServerEvent
) :-
    ClientHello = cat(CR, ClientDHPublic),
    dh_public(ServerExponent, ServerDHPublic),
    s1_dh_server_shared(ServerExponent, ClientDHPublic, SharedSecret),
    s1_session_keys_from_secret(
        CR, SR, SharedSecret, keys(_, ServerHandshakeKey, _, _)
    ),
    ServerHello = cat(SR, ServerDHPublic),
    s1_server_transcripts(
        CR, SR, ClientDHPublic, ServerDHPublic,
        Server, ServerPK, CA,
        Certificate, CertificateVerify, FinishedTranscript
    ),
    server_finished(FinishedTranscript, ServerHandshakeKey, ServerFinished),
    server_flight(Certificate, CertificateVerify, ServerFinished, Flight),
    encrypted_server_flight(Flight, ServerHandshakeKey, EncryptedServerFlight),
    ServerState = s1_server_state(
        ServerRun, CR, SR, ClientDHPublic, ServerDHPublic,
        Server, ServerPK, CA, EncryptedServerFlight,
        FinishedTranscript, ServerHandshakeKey
    ),
    ServerEvent = server_sent(
        ServerRun, CR, SR, ClientDHPublic, ServerDHPublic,
        Server, ServerPK, CA
    ).

s1_client_complete(
    s1_client_state(ClientRun, CR, ClientExponent, ClientDHPublic),
    ServerHello, EncryptedServerFlight,
    Server, ServerPK, CA,
    ClientFinished,
    client_completed(
        ClientRun, CR, SR, ClientDHPublic, ServerDHPublic,
        Server, ServerPK, CA
    )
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
    s1_trusted_ca(CA),
    s1_ca_issued_certificate(CA, Server, ServerPK, ExpectedCertificate),
    Certificate = ExpectedCertificate,
    s1_verify_server_transcript(
        CR, SR, ClientDHPublic, ServerDHPublic,
        Server, ServerPK, Certificate, CertificateVerify
    ),
    FinishedTranscript =
        transcript(cat(CR, ClientDHPublic),
                   cat(SR, ServerDHPublic),
                   Certificate,
                   CertificateVerify),
    server_finished(FinishedTranscript, ServerHandshakeKey,
                    ExpectedServerFinished),
    ServerFinished = ExpectedServerFinished,
    client_finished(
        FinishedTranscript, ServerFinished,
        ClientHandshakeKey, ClientFinished
    ).

s1_client_accepts_flight(
    ClientState, ServerHello, EncryptedServerFlight,
    Server, ServerPK, CA
) :-
    s1_client_complete(
        ClientState, ServerHello, EncryptedServerFlight,
        Server, ServerPK, CA, _ClientFinished, _ClientEvent
    ).

% ------------------------------------------------------------------
% 5. CPSA S1 correspondence
% ------------------------------------------------------------------

s1_correspondence(
    client_completed(_ClientRun, CR, SR, ClientDHPublic,
                     ServerDHPublic, Server, ServerPK, CA),
    server_sent(_ServerRun, CR, SR, ClientDHPublic,
                ServerDHPublic, Server, ServerPK, CA)
).

% Bounded two-pair witness; not universal quantification.
s1_two_pair_witness(ClientEvent1, ServerEvent1,
                    ClientEvent2, ServerEvent2) :-
    s1_correspondence(ClientEvent1, ServerEvent1),
    s1_correspondence(ClientEvent2, ServerEvent2).

% ------------------------------------------------------------------
% 6. Active DH-share substitution by Mallory
%
% Mallory can replace either peer's public share with a share derived
% from an exponent she knows. These rules model message tampering; they
% do not grant Mallory the ability to forge the server's signature.
% ------------------------------------------------------------------

s1_intruder_substitute_client_share(
    cat(CR, exp(gen, _OriginalClientExponent)),
    MalloryExponent,
    cat(CR, MalloryClientDHPublic)
) :-
    knows(mallory, MalloryExponent),
    dh_public(MalloryExponent, MalloryClientDHPublic).

s1_intruder_substitute_server_share(
    cat(SR, exp(gen, _OriginalServerExponent)),
    MalloryExponent,
    cat(SR, MalloryServerDHPublic)
) :-
    knows(mallory, MalloryExponent),
    dh_public(MalloryExponent, MalloryServerDHPublic).
