% Tests for the revised TLS 1.3 S1 authentication boundary.
% Load tls13_terms.pl, revised model, then this file.

s1_trusted_ca(ca).

% Explicit CA issuance: the certificate token is opaque.
s1_ca_issued_certificate(ca, server, server_pk, cert_token_server_ca).
s1_ca_issued_certificate(evil_ca, server, server_pk, cert_token_server_evil_ca).

% Idealized DH assumptions for the bounded sessions.
s1_dh_exchange(exp(gen, client_x_a), exp(gen, server_y_a), dh_secret(session_a)).
s1_dh_exchange(exp(gen, client_x_b), exp(gen, server_y_b), dh_secret(session_b)).
s1_dh_exchange(exp(gen, client_x_c), exp(gen, server_y_c), dh_secret(session_c)).
s1_dh_exchange(exp(gen, client_x_untrusted), exp(gen, server_y_untrusted),
               dh_secret(session_untrusted)).

% Authorized signatures are explicit environment facts. Each token is
% opaque and tied to the complete modeled handshake context.
s1_authorized_signature(server, server_pk, cr_a, sr_a,
    exp(gen, client_x_a), exp(gen, server_y_a),
    cert_token_server_ca, sig_token_a).

s1_authorized_signature(server, server_pk, cr_c, sr_c,
    exp(gen, client_x_c), exp(gen, server_y_c),
    cert_token_server_ca, sig_token_c).

s1_authorized_signature(server, server_pk, cr_untrusted, sr_untrusted,
    exp(gen, client_x_untrusted), exp(gen, server_y_untrusted),
    cert_token_server_evil_ca, sig_token_untrusted).

% A second server identity has its own CA-issued certificate and signature.
s1_ca_issued_certificate(ca, server_b, server_b_pk, cert_token_server_b).
s1_authorized_signature(server_b, server_b_pk, cr_b, sr_b,
    exp(gen, client_x_b), exp(gen, server_y_b),
    cert_token_server_b, sig_token_b).

% Honest unchanged forwarding and CPSA S1 event correspondence.
test_s1_honest_forwarding_correspondence :-
    s1_client_start(client_run_a, cr_a, client_x_a, ClientHello, ClientState),
    s1_intercept(s1_packet(client, server, ClientHello, sent), InterceptedCH),
    s1_forward(InterceptedCH, DeliveredCH),
    s1_delivered_to(DeliveredCH, server, ReceivedCH),
    s1_server_start(server_run_a, ReceivedCH, sr_a, server_y_a,
        server, server_pk, ca, ServerHello, ServerFlight, _ServerState, ServerEvent),
    s1_intercept(s1_packet(server, client, cat(ServerHello, ServerFlight), sent),
                 InterceptedSF),
    s1_forward(InterceptedSF, DeliveredSF),
    s1_delivered_to(DeliveredSF, client, cat(ReceivedSH, ReceivedFlight)),
    s1_client_complete(ClientState, ReceivedSH, ReceivedFlight,
        server, server_pk, ca, _ClientFinished, ClientEvent),
    s1_correspondence(ClientEvent, ServerEvent).

% Cross-session replay is rejected.
test_s1_rejects_cross_session_server_flight_replay :-
    s1_client_start(client_run_a_replay, cr_a, client_x_a, ClientHelloA, _),
    s1_server_start(server_run_a_replay, ClientHelloA, sr_a, server_y_a,
        server, server_pk, ca, ServerHelloA, ServerFlightA, _, _),
    s1_client_start(client_run_b_replay, cr_b, client_x_b, _, ClientStateB),
    not s1_client_accepts_flight(ClientStateB, ServerHelloA, ServerFlightA,
                                  server, server_pk, ca).

% Modified CertificateVerify token has no authorization fact.
test_s1_rejects_modified_certificate_verify :-
    s1_client_start(client_run_c_tamper, cr_c, client_x_c, ClientHello, ClientState),
    s1_server_start(server_run_c_tamper, ClientHello, sr_c, server_y_c,
        server, server_pk, ca, ServerHello, ServerFlight, _, _),
    ServerFlight = enc(server_flight(Certificate, _CV, ServerFinished), SHK),
    ModifiedFlight = enc(
        server_flight(Certificate, forged_signature_token, ServerFinished), SHK),
    not s1_client_accepts_flight(ClientState, ServerHello, ModifiedFlight,
                                 server, server_pk, ca).

% A trusted CA name alone is insufficient: this forged certificate token
% has no corresponding CA-issuance fact.
test_s1_rejects_forged_certificate :-
    s1_client_start(client_run_a_cert_forge, cr_a, client_x_a, ClientHello, ClientState),
    s1_server_start(server_run_a_cert_forge, ClientHello, sr_a, server_y_a,
        server, server_pk, ca, ServerHello, _Flight,
        s1_server_state(_, _, _, _, _, _, _, _, _, _, ServerHandshakeKey), _),
    % Preserve the genuine session key and finished value so rejection
    % is not caused merely by an incorrect ciphertext key.
    s1_session_keys_from_secret(cr_a, sr_a, dh_secret(session_a),
        keys(_, ServerHandshakeKey, _, _)),
    ForgedFlight = enc(
        server_flight(forged_certificate_token, sig_token_a, _ServerFinished),
        ServerHandshakeKey),
    not s1_client_accepts_flight(ClientState, ServerHello, ForgedFlight,
                                 server, server_pk, ca).

% A server signature token not authorized for this transcript/context is rejected.
test_s1_rejects_forged_signature :-
    s1_client_start(client_run_a_sig_forge, cr_a, client_x_a, ClientHello, ClientState),
    s1_server_start(server_run_a_sig_forge, ClientHello, sr_a, server_y_a,
        server, server_pk, ca, ServerHello, ServerFlight, _, _),
    ServerFlight = enc(server_flight(Certificate, _CV, ServerFinished), SHK),
    ForgedFlight = enc(
        server_flight(Certificate, forged_signature_token, ServerFinished), SHK),
    not s1_client_accepts_flight(ClientState, ServerHello, ForgedFlight,
                                 server, server_pk, ca).

% A certificate issued under an untrusted CA is rejected.
test_s1_rejects_untrusted_ca :-
    s1_client_start(client_run_untrusted, cr_untrusted, client_x_untrusted,
                    ClientHello, ClientState),
    s1_server_start(server_run_untrusted, ClientHello, sr_untrusted,
        server_y_untrusted, server, server_pk, evil_ca,
        ServerHello, ServerFlight, _, _),
    not s1_client_accepts_flight(ClientState, ServerHello, ServerFlight,
                                 server, server_pk, evil_ca).

% Changing ServerHello random changes the transcript and fails signature
% authorization (and also changes the derived traffic key).
test_s1_rejects_modified_server_random :-
    s1_client_start(client_run_random_tamper, cr_c, client_x_c, ClientHello, ClientState),
    s1_server_start(server_run_random_tamper, ClientHello, sr_c, server_y_c,
        server, server_pk, ca, ServerHello, ServerFlight, _, _),
    ServerHello = cat(_OriginalSR, ServerDHPublic),
    ModifiedServerHello = cat(sr_modified, ServerDHPublic),
    not s1_client_accepts_flight(ClientState, ModifiedServerHello, ServerFlight,
                                 server, server_pk, ca).

% Parameter mismatch in CPSA correspondence.
test_s1_rejects_correspondence_parameter_mismatch :-
    ClientEvent = client_completed(client_local, cr_expected, sr_same,
        exp(gen, client_share), exp(gen, server_share), server, server_pk, ca),
    WrongServerEvent = server_sent(server_local, cr_other, sr_same,
        exp(gen, client_share), exp(gen, server_share), server, server_pk, ca),
    not s1_correspondence(ClientEvent, WrongServerEvent).

% One captured server flight is replayed against two distinct client runs.
test_s1_rejects_replay_across_multiple_client_runs :-
    s1_client_start(client_run_a_multi_replay, cr_a, client_x_a, ClientHelloA, _),
    s1_server_start(server_run_a_multi_replay, ClientHelloA, sr_a, server_y_a,
        server, server_pk, ca, ServerHelloA, ServerFlightA, _, _),
    s1_client_start(client_run_b_multi_replay, cr_b, client_x_b, _, ClientStateB),
    s1_client_start(client_run_c_multi_replay, cr_c, client_x_c, _, ClientStateC),
    not s1_client_accepts_flight(ClientStateB, ServerHelloA, ServerFlightA,
                                  server, server_pk, ca),
    not s1_client_accepts_flight(ClientStateC, ServerHelloA, ServerFlightA,
                                  server, server_pk, ca).

% A valid signature token from session C cannot authenticate session A.
% Recompute Finished with A's handshake key so rejection is due to the
% authorization relation, not a stale Finished value.
test_s1_rejects_cross_session_signature_substitution :-
    s1_client_start(client_run_a_sig_sub, cr_a, client_x_a, _, ClientStateA),
    s1_session_keys_from_secret(cr_a, sr_a, dh_secret(session_a),
        keys(_, ServerHandshakeKey, _, _)),
    Transcript = transcript(
        cat(cr_a, exp(gen, client_x_a)),
        cat(sr_a, exp(gen, server_y_a)),
        cert_token_server_ca, sig_token_c),
    server_finished(Transcript, ServerHandshakeKey, RecomputedFinished),
    server_flight(cert_token_server_ca, sig_token_c, RecomputedFinished, Flight),
    encrypted_server_flight(Flight, ServerHandshakeKey, EncryptedFlight),
    ServerHelloA = cat(sr_a, exp(gen, server_y_a)),
    not s1_client_accepts_flight(ClientStateA, ServerHelloA, EncryptedFlight,
                                  server, server_pk, ca).

% A genuinely authorized certificate and signature from server_b are
% first established by a separate honest server_b execution. Mallory then
% substitutes that identity's certificate/signature into client A's
% handshake. The Finished value is recomputed with A's handshake key, so
% rejection is not caused by stale encryption or Finished material.
test_s1_rejects_cross_session_certificate_substitution :-
    s1_client_start(client_run_a_cert_sub, cr_a, client_x_a, _, ClientStateA),
    s1_server_start(server_run_b_cert_source,
        cat(cr_b, exp(gen, client_x_b)),
        sr_b, server_y_b, server_b, server_b_pk, ca,
        _ServerHelloB, _ServerFlightB, _ServerStateB, _ServerEventB),
    s1_obtain_server_certificate(ca, server_b, server_b_pk,
                                  cert_token_server_b),
    s1_sign_server_transcript(
        cr_b, sr_b, exp(gen, client_x_b), exp(gen, server_y_b),
        server_b, server_b_pk, cert_token_server_b, sig_token_b),
    s1_session_keys_from_secret(cr_a, sr_a, dh_secret(session_a),
        keys(_, ServerHandshakeKey, _, _)),
    Transcript = transcript(
        cat(cr_a, exp(gen, client_x_a)),
        cat(sr_a, exp(gen, server_y_a)),
        cert_token_server_b, sig_token_b),
    server_finished(Transcript, ServerHandshakeKey, RecomputedFinished),
    server_flight(cert_token_server_b, sig_token_b, RecomputedFinished, Flight),
    encrypted_server_flight(Flight, ServerHandshakeKey, EncryptedFlight),
    ServerHelloA = cat(sr_a, exp(gen, server_y_a)),
    not s1_client_accepts_flight(ClientStateA, ServerHelloA, EncryptedFlight,
                                  server, server_pk, ca).

test_tls13_cpsa_s1_intruder_extension_all :-
    test_s1_honest_forwarding_correspondence,
    test_s1_rejects_cross_session_server_flight_replay,
    test_s1_rejects_modified_certificate_verify,
    test_s1_rejects_forged_certificate,
    test_s1_rejects_forged_signature,
    test_s1_rejects_modified_server_random,
    test_s1_rejects_untrusted_ca,
    test_s1_rejects_correspondence_parameter_mismatch,
    test_s1_rejects_replay_across_multiple_client_runs,
    test_s1_rejects_cross_session_signature_substitution,
    test_s1_rejects_cross_session_certificate_substitution.

?- test_tls13_cpsa_s1_intruder_extension_all.
