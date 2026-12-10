% Adversarial S1 tests for tls13_agreement_cpsa_s1_adversarial.pl
%
% Load tls13_terms.pl, then tls13_agreement_cpsa_s1_adversarial.pl,
% then this file.

% Trusted environment assumptions.
s1_trusted_ca(ca).
s1_server_keypair(server, server_pk, server_sk).

% Idealized DH axioms: these are test-environment assumptions, not
% messages or constructors available to Mallory.
s1_dh_exchange(
    exp(gen, client_x_a), exp(gen, server_y_a), dh_secret(session_a)
).
s1_dh_exchange(
    exp(gen, client_x_b), exp(gen, server_y_b), dh_secret(session_b)
).
s1_dh_exchange(
    exp(gen, client_x_c), exp(gen, server_y_c), dh_secret(session_c)
).
s1_dh_exchange(
    exp(gen, client_x_untrusted), exp(gen, server_y_untrusted),
    dh_secret(session_untrusted)
).

% Honest exchange: Mallory forwards all three modeled flights unchanged.
test_s1_honest_forwarding_correspondence :-
    s1_client_start(client_run_a, cr_a, client_x_a, ClientHello, ClientState),
    s1_intercept(
        s1_packet(client, server, ClientHello, sent), InterceptedCH
    ),
    s1_forward(InterceptedCH, DeliveredCH),
    s1_delivered_to(DeliveredCH, server, ReceivedCH),
    s1_server_start(
        server_run_a, ReceivedCH, sr_a, server_y_a,
        server, server_pk, server_sk, ca,
        ServerHello, ServerFlight, ServerState, ServerEvent
    ),
    s1_intercept(
        s1_packet(server, client, cat(ServerHello, ServerFlight), sent),
        InterceptedSF
    ),
    s1_forward(InterceptedSF, DeliveredSF),
    s1_delivered_to(DeliveredSF, client, cat(ReceivedSH, ReceivedFlight)),
    s1_client_complete(
        ClientState, ReceivedSH, ReceivedFlight,
        server, server_pk, ca, _ClientFinished, ClientEvent
    ),
    s1_correspondence(ClientEvent, ServerEvent),
    ServerState = s1_server_state(
        server_run_a, cr_a, sr_a, exp(gen, client_x_a),
        exp(gen, server_y_a), server, server_pk, server_sk, ca,
        ServerFlight, _FinishedTranscript, _ServerHandshakeKey
    ).

% A server flight from session A cannot complete a distinct client run B.
test_s1_rejects_cross_session_server_flight_replay :-
    s1_client_start(client_run_a_replay, cr_a, client_x_a,
                    ClientHelloA, _ClientStateA),
    s1_server_start(
        server_run_a_replay, ClientHelloA, sr_a, server_y_a,
        server, server_pk, server_sk, ca,
        ServerHelloA, ServerFlightA, _ServerStateA, _ServerEventA
    ),
    s1_client_start(client_run_b_replay, cr_b, client_x_b,
                    _ClientHelloB, ClientStateB),
    not s1_client_accepts_flight(
        ClientStateB, ServerHelloA, ServerFlightA,
        server, server_pk, ca
    ).

% Replacing CertificateVerify while preserving the ciphertext key and
% all other fields must cause client validation to fail.
test_s1_rejects_modified_certificate_verify :-
    s1_client_start(client_run_c_tamper, cr_c, client_x_c,
                    ClientHello, ClientState),
    s1_server_start(
        server_run_c_tamper, ClientHello, sr_c, server_y_c,
        server, server_pk, server_sk, ca,
        ServerHello, ServerFlight, _ServerState, _ServerEvent
    ),
    ServerFlight = enc(
        server_flight(Certificate, _OriginalCV, ServerFinished),
        ServerHandshakeKey
    ),
    ModifiedCV = signature(hash(modified_transcript), server_pk),
    ModifiedFlight = enc(
        server_flight(Certificate, ModifiedCV, ServerFinished),
        ServerHandshakeKey
    ),
    not s1_client_accepts_flight(
        ClientState, ServerHello, ModifiedFlight,
        server, server_pk, ca
    ).

% A syntactically consistent certificate under an untrusted CA is not
% accepted by the client.
test_s1_rejects_untrusted_ca :-
    s1_client_start(client_run_untrusted, cr_untrusted, client_x_untrusted,
                    ClientHello, ClientState),
    s1_server_start(
        server_run_untrusted, ClientHello, sr_untrusted, server_y_untrusted,
        server, server_pk, server_sk, evil_ca,
        ServerHello, ServerFlight, _ServerState, _ServerEvent
    ),
    not s1_client_accepts_flight(
        ClientState, ServerHello, ServerFlight,
        server, server_pk, evil_ca
    ).

% Changing the server random changes the traffic key and transcript.
test_s1_rejects_modified_server_random :-
    s1_client_start(client_run_random_tamper, cr_c, client_x_c,
                    ClientHello, ClientState),
    s1_server_start(
        server_run_random_tamper, ClientHello, sr_c, server_y_c,
        server, server_pk, server_sk, ca,
        ServerHello, ServerFlight, _ServerState, _ServerEvent
    ),
    ServerHello = cat(_OriginalSR, ServerDHPublic),
    ModifiedServerHello = cat(sr_modified, ServerDHPublic),
    not s1_client_accepts_flight(
        ClientState, ModifiedServerHello, ServerFlight,
        server, server_pk, ca
    ).

% Arbitrary injected ciphertext cannot be validated under this client's
% derived server handshake key. Use a valid ServerHello so this test
% reaches the ciphertext-key check rather than failing at DH setup.
test_s1_rejects_injected_server_flight :-
    s1_client_start(client_run_injected, cr_a, client_x_a,
                    ClientHello, ClientState),
    s1_server_start(
        server_run_injected, ClientHello, sr_a, server_y_a,
        server, server_pk, server_sk, ca,
        ServerHello, _ValidServerFlight, _ServerState, _ServerEvent
    ),
    ForgedCiphertext = enc(
        server_flight(forged_certificate, forged_signature, forged_finished),
        attacker_key
    ),
    not s1_client_accepts_flight(
        ClientState, ServerHello, ForgedCiphertext,
        server, server_pk, ca
    ).

% Parameter-level correspondence must reject a server event with a
% different client random, even if the remaining fields are equal.
test_s1_rejects_correspondence_parameter_mismatch :-
    ClientEvent = client_completed(
        client_local, cr_expected, sr_same,
        exp(gen, client_share), exp(gen, server_share),
        server, server_pk, ca
    ),
    WrongServerEvent = server_sent(
        server_local, cr_other, sr_same,
        exp(gen, client_share), exp(gen, server_share),
        server, server_pk, ca
    ),
    not s1_correspondence(ClientEvent, WrongServerEvent).

test_tls13_cpsa_s1_adversarial_all :-
    test_s1_honest_forwarding_correspondence,
    test_s1_rejects_cross_session_server_flight_replay,
    test_s1_rejects_modified_certificate_verify,
    test_s1_rejects_modified_server_random,
    test_s1_rejects_untrusted_ca,
    test_s1_rejects_injected_server_flight,
    test_s1_rejects_correspondence_parameter_mismatch.

?- test_tls13_cpsa_s1_adversarial_all.
