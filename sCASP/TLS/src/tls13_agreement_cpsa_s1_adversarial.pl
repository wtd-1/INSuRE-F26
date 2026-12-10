% TLS 1.3 server-authenticated CPSA S1 comparison layer.
%
% This is a separate exploratory model. It does not modify the existing
% tls13_terms.pl, tls13_roles.pl, or tls13_agreement.pl.
%
% Load order:
%   src/tls13_terms.pl
%   src/tls13_agreement_cpsa_s1_adversarial.pl
%   tests/test_tls13_cpsa_s1_adversarial.pl
%
% CPSA S1 mapping:
%   CPSA client point 5 (client handshake complete) corresponds to
%   a matching CPSA server point 4 (server has sent its authenticated
%   server flight). It does NOT require the server to have accepted
%   ClientFinished. That latter condition would impose client
%   authentication, which server-only TLS does not provide.
%
% DH boundary:
%   s1_dh_exchange/3 is a trusted, explicit idealized-DH assumption
%   supplied by the test environment. Neither the attacker nor the
%   network model has a rule to query or construct this relation.
%
% Cryptographic boundary:
%   CertificateVerify is represented by a public/private-key signature
%   abstraction. Certificate validation requires a configured trusted
%   CA. This is symbolic, not concrete TLS cryptography.

% ------------------------------------------------------------------
% 1. Explicit idealized DH interface
% ------------------------------------------------------------------

s1_dh_client_shared(ClientExponent, ServerDHPublic, SharedSecret) :-
    dh_public(ClientExponent, ClientDHPublic),
    s1_dh_exchange(ClientDHPublic, ServerDHPublic, SharedSecret).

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
% 2. Certificate and CertificateVerify abstractions
% ------------------------------------------------------------------

% Environment facts:
%   s1_trusted_ca(CA).
%   s1_server_keypair(Server, ServerPK, ServerSK).
%
% The signing operation requires the private-key association. The
% verification term is checked using ServerPK, not ServerSK.

s1_sign_server_transcript(
    Transcript, Server, ServerPK, ServerSK,
    signature(hash(Transcript), ServerPK)
) :-
    s1_server_keypair(Server, ServerPK, ServerSK).

s1_verify_server_transcript(
    Transcript, ServerPK,
    signature(hash(Transcript), ServerPK)
).

s1_server_transcripts(
    CR, SR, ClientDHPublic, ServerDHPublic,
    Server, ServerPK, CA, ServerSK,
    Certificate, CertTranscript, CertificateVerify, FinishedTranscript
) :-
    ClientHello = cat(CR, ClientDHPublic),
    ServerHello = cat(SR, ServerDHPublic),
    certificate(Server, ServerPK, CA, Certificate),
    CertTranscript = transcript(ClientHello, ServerHello, Certificate),
    s1_sign_server_transcript(
        CertTranscript, Server, ServerPK, ServerSK, CertificateVerify
    ),
    FinishedTranscript = transcript(CertTranscript, CertificateVerify).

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

% ClientRun is local strand identity and is not transmitted.
s1_client_start(
    ClientRun, CR, ClientExponent, ClientHello,
    s1_client_state(ClientRun, CR, ClientExponent, ClientDHPublic)
) :-
    dh_public(ClientExponent, ClientDHPublic),
    ClientHello = cat(CR, ClientDHPublic).

% Server receives only the ClientHello message. ServerRun and the
% server exponent are local execution state, not wire fields.
s1_server_start(
    ServerRun, ClientHello,
    SR, ServerExponent, Server, ServerPK, ServerSK, CA,
    ServerHello, EncryptedServerFlight, ServerState, ServerEvent
) :-
    ClientHello = cat(CR, ClientDHPublic),
    dh_public(ServerExponent, ServerDHPublic),
    s1_dh_server_shared(ServerExponent, ClientDHPublic, SharedSecret),
    s1_session_keys_from_secret(
        CR, SR, SharedSecret,
        keys(_, ServerHandshakeKey, _, _)
    ),
    ServerHello = cat(SR, ServerDHPublic),
    s1_server_transcripts(
        CR, SR, ClientDHPublic, ServerDHPublic,
        Server, ServerPK, CA, ServerSK,
        Certificate, CertTranscript, CertificateVerify, FinishedTranscript
    ),
    server_finished(FinishedTranscript, ServerHandshakeKey, ServerFinished),
    server_flight(Certificate, CertificateVerify, ServerFinished, Flight),
    encrypted_server_flight(Flight, ServerHandshakeKey, EncryptedServerFlight),
    ServerState = s1_server_state(
        ServerRun, CR, SR, ClientDHPublic, ServerDHPublic,
        Server, ServerPK, ServerSK, CA,
        EncryptedServerFlight, FinishedTranscript, ServerHandshakeKey
    ),
    ServerEvent = server_sent(
        ServerRun, CR, SR, ClientDHPublic, ServerDHPublic,
        Server, ServerPK, CA
    ).

% Client validates the actual ServerHello and encrypted flight supplied
% to it. A trusted CA and a valid CertificateVerify are required.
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
    certificate(Server, ServerPK, CA, ExpectedCertificate),
    Certificate = ExpectedCertificate,
    ClientHello = cat(CR, ClientDHPublic),
    CertTranscript = transcript(ClientHello, ServerHello, Certificate),
    s1_verify_server_transcript(
        CertTranscript, ServerPK, CertificateVerify
    ),
    FinishedTranscript = transcript(CertTranscript, CertificateVerify),
    server_finished(FinishedTranscript, ServerHandshakeKey,
                    ExpectedServerFinished),
    ServerFinished = ExpectedServerFinished,
    client_finished(
        FinishedTranscript, ServerFinished,
        ClientHandshakeKey, ClientFinished
    ).

% Input-only wrapper for negative tests. Keeping generated outputs local
% avoids treating a particular expected output term as the attack condition.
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

% CPSA S1 asks for a matching server execution at the server-flight
% send point. It does not require server acceptance of ClientFinished.
s1_correspondence(
    client_completed(_ClientRun, CR, SR, ClientDHPublic,
                     ServerDHPublic, Server, ServerPK, CA),
    server_sent(_ServerRun, CR, SR, ClientDHPublic,
                ServerDHPublic, Server, ServerPK, CA)
).

% Bounded two-pair witness only; this is not universal quantification.
s1_two_pair_witness(
    ClientEvent1, ServerEvent1,
    ClientEvent2, ServerEvent2
) :-
    s1_correspondence(ClientEvent1, ServerEvent1),
    s1_correspondence(ClientEvent2, ServerEvent2).
