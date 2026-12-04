
% ==================================================
% TLS 1.3 Integrated Security Tests
% ==================================================

% --------------------------------------------------
% Test 1: Honest client accepts the genuine server
% --------------------------------------------------

test_honest_server_authentication :-

    honest_server_authentication(
        Certificate,
        CertificateVerify,
        Finished
    ),

    client_accepts_server(
        Certificate,
        CertificateVerify,
        Finished
    ).

% --------------------------------------------------
% Test 2: Mallory observes public DH shares
% --------------------------------------------------

test_public_dh_observation :-

    intruder_knows(exp(gen, client_x)),
    intruder_knows(exp(gen, server_y)).

% --------------------------------------------------
% Test 3: Mallory cannot learn handshake keys
% --------------------------------------------------

test_handshake_key_secrecy :-

    server_handshake_key_secret,
    client_handshake_key_secret.

% --------------------------------------------------
% Test 4: Mallory cannot learn application keys
% --------------------------------------------------

test_application_key_secrecy :-

    application_keys_secret.

% --------------------------------------------------
% Test 5: Mallory sees ciphertext but not plaintext
% --------------------------------------------------

test_encrypted_server_flight_protection :-

    tls13_security_exchange(
        exchange(
            _,
            _,
            EncryptedServerFlight,
            _,
            _,
            _
        )
    ),

    intruder_knows(EncryptedServerFlight),

    EncryptedServerFlight =
        enc(ServerFlight, ServerHandshakeKey),

    tls13_security_keys(
        keys(_, ServerHandshakeKey, _, _)
    ),

    not intruder_knows(ServerFlight).

% --------------------------------------------------
% Test 6: Client rejects a forged CertificateVerify
% --------------------------------------------------

test_reject_forged_certificate_verify :-

    honest_server_authentication(
        Certificate,
        _CorrectCertificateVerify,
        Finished
    ),

    server_cert_verify_transcript(
        cr,
        sr,
        client_x,
        server_y,
        server,
        server_pk,
        ca,
        Transcript
    ),

    not client_accepts_server(
        Certificate,
        enc(hash(Transcript), mallory_sk),
        Finished
    ).

% --------------------------------------------------
% Test 7: Client rejects a modified Finished message
% --------------------------------------------------

test_reject_modified_finished :-

    honest_server_authentication(
        Certificate,
        CertificateVerify,
        _CorrectFinished
    ),

    not client_accepts_server(
        Certificate,
        CertificateVerify,
        mallory_finished
    ).

% --------------------------------------------------
% Test 8: Client rejects Mallory's certificate
% --------------------------------------------------

test_reject_mallory_certificate :-

    honest_server_authentication(
        _Certificate,
        CertificateVerify,
        Finished
    ),

    not client_accepts_server(
        cat(
            mallory,
            mallory_pk,
            enc(hash(mallory, mallory_pk), privk(mallory))
        ),
        CertificateVerify,
        Finished
    ).


% --------------------------------------------------
% Test 9: Client completes the handshake successfully
% --------------------------------------------------

test_client_completes_handshake :-

    honest_server_authentication(
        Certificate,
        CertificateVerify,
        ServerFinished
    ),

    client_completes_handshake(
        Certificate,
        CertificateVerify,
        ServerFinished,
        EncryptedClientFinished
    ),

    tls13_security_keys(
        keys(ClientHandshakeKey, _, _, _)
    ),

    EncryptedClientFinished =
        enc(ClientFinished, ClientHandshakeKey).


% --------------------------------------------------
% Test 10: Client Finished has the expected contents
% --------------------------------------------------

test_client_finished_contents :-

    honest_server_authentication(
        Certificate,
        CertificateVerify,
        ServerFinished
    ),

    client_completes_handshake(
        Certificate,
        CertificateVerify,
        ServerFinished,
        enc(ClientFinished, ClientHandshakeKey)
    ),

    server_finished_transcript(
        cr, sr, client_x, server_y,
        server, server_pk, ca, server_sk,
        ServerTranscript
    ),

    tls13_security_keys(
        keys(ExpectedClientHandshakeKey, _, _, _)
    ),

    ClientHandshakeKey = ExpectedClientHandshakeKey,

    client_finished(
        ServerTranscript,
        ServerFinished,
        ExpectedClientHandshakeKey,
        ClientFinished
    ).


% --------------------------------------------------
% Test 11: Client rejects a forged CertificateVerify
% during handshake completion
% --------------------------------------------------

test_reject_forged_client_handshake :-

    honest_server_authentication(
        Certificate,
        _CorrectCertificateVerify,
        ServerFinished
    ),

    server_cert_verify_transcript(
        cr, sr, client_x, server_y,
        server, server_pk, ca, Transcript
    ),

    not client_completes_handshake(
        Certificate,
        enc(hash(Transcript), mallory_sk),
        ServerFinished,
        _
    ).


% --------------------------------------------------
% Test 12: Client rejects a modified server Finished
% during handshake completion
% --------------------------------------------------

test_reject_modified_client_handshake :-

    honest_server_authentication(
        Certificate,
        CertificateVerify,
        _CorrectServerFinished
    ),

    not client_completes_handshake(
        Certificate,
        CertificateVerify,
        mallory_finished,
        _
    ).

% --------------------------------------------------
% Test 13: Client sends application data successfully
% --------------------------------------------------

test_client_application_data_delivery :-

    client_sends_application_data(
        application_request,
        EncryptedClientFinished,
        EncryptedApplicationData
    ),

    server_receives_client_application_data(
        EncryptedClientFinished,
        EncryptedApplicationData,
        application_request
    ).


% --------------------------------------------------
% Test 14: Client uses the client application key
% --------------------------------------------------

test_client_application_data_uses_client_key :-

    client_sends_application_data(
        application_request,
        _,
        enc(application_request, ClientApplicationKey)
    ),

    tls13_security_keys(
        keys(_, _, ExpectedClientApplicationKey, _)
    ),

    ClientApplicationKey = ExpectedClientApplicationKey.


% --------------------------------------------------
% Test 15: Server rejects data encrypted with SAK
% --------------------------------------------------

test_server_rejects_wrong_application_key :-

    client_sends_application_data(
        application_request,
        EncryptedClientFinished,
        _
    ),

    % First establish that the client Finished is valid.
    server_accepts_client_finished(
        EncryptedClientFinished
    ),

    % Obtain the server-to-client application key.
    tls13_security_keys(
        keys(_, _, _, ServerApplicationKey)
    ),

    % The server must reject client data encrypted with SAK.
    not server_receives_client_application_data(
        EncryptedClientFinished,
        enc(application_request, ServerApplicationKey),
        _
    ).

% --------------------------------------------------
% Test 16: Server rejects data before client Finished
% --------------------------------------------------

test_server_rejects_application_data_before_finished :-

    tls13_security_keys(
        keys(_, _, ClientApplicationKey, _)
    ),

    not server_receives_client_application_data(
        mallory_finished,
        enc(application_request, ClientApplicationKey),
        _
    ).

% --------------------------------------------------
% Test 17: Server sends application data successfully
% --------------------------------------------------

test_server_application_data_delivery :-

    honest_server_authentication(
        Certificate,
        CertificateVerify,
        ServerFinished
    ),

    client_completes_handshake(
        Certificate,
        CertificateVerify,
        ServerFinished,
        EncryptedClientFinished
    ),

    server_sends_application_data(
        EncryptedClientFinished,
        application_response,
        EncryptedApplicationData
    ),

    client_receives_server_application_data(
        Certificate,
        CertificateVerify,
        ServerFinished,
        EncryptedApplicationData,
        application_response
    ).


% --------------------------------------------------
% Test 18: Server uses the server application key
% --------------------------------------------------

test_server_application_data_uses_server_key :-

    honest_server_authentication(
        Certificate,
        CertificateVerify,
        ServerFinished
    ),

    client_completes_handshake(
        Certificate,
        CertificateVerify,
        ServerFinished,
        EncryptedClientFinished
    ),

    server_sends_application_data(
        EncryptedClientFinished,
        application_response,
        enc(application_response, ServerApplicationKey)
    ),

    tls13_security_keys(
        keys(_, _, _, ExpectedServerApplicationKey)
    ),

    ServerApplicationKey = ExpectedServerApplicationKey.


% --------------------------------------------------
% Test 19: Client rejects data encrypted with CAK
% --------------------------------------------------

test_client_rejects_wrong_application_key :-

    honest_server_authentication(
        Certificate,
        CertificateVerify,
        ServerFinished
    ),

    client_completes_handshake(
        Certificate,
        CertificateVerify,
        ServerFinished,
        _
    ),

    tls13_security_keys(
        keys(_, _, ClientApplicationKey, _)
    ),

    not client_receives_server_application_data(
        Certificate,
        CertificateVerify,
        ServerFinished,
        enc(application_response, ClientApplicationKey),
        _
    ).


% --------------------------------------------------
% Test 20: Client rejects application data before
%          authenticating the server
% --------------------------------------------------

test_client_rejects_application_data_before_authentication :-

    honest_server_authentication(
        Certificate,
        _CorrectCertificateVerify,
        ServerFinished
    ),

    tls13_security_keys(
        keys(_, _, _, ServerApplicationKey)
    ),

    not client_receives_server_application_data(
        Certificate,
        mallory_certificate_verify,
        ServerFinished,
        enc(application_response, ServerApplicationKey),
        _
    ).

% --------------------------------------------------
% Test 21: Mallory cannot read application data
% --------------------------------------------------

test_intruder_cannot_read_application_data :-

    % Obtain the application ciphertexts from the
    % same honest TLS 1.3 exchange.
    tls13_security_exchange(
        exchange(
            _,
            _,
            _,
            _,
            EncryptedRequest,
            EncryptedResponse
        )
    ),

    % Mallory can observe both ciphertexts.
    intruder_knows(EncryptedRequest),
    intruder_knows(EncryptedResponse),

    % Mallory cannot recover either plaintext.
    not intruder_knows(application_request),
    not intruder_knows(application_response).

% --------------------------------------------------
% Diagnostic: Client application key secrecy
% --------------------------------------------------

test_diagnostic_client_application_key_secrecy :-

    tls13_security_keys(
        keys(_, _, ClientApplicationKey, _)
    ),

    not intruder_knows(ClientApplicationKey).

% --------------------------------------------------
% Diagnostic: Server application key secrecy
% --------------------------------------------------

test_diagnostic_server_application_key_secrecy :-

    tls13_security_keys(
        keys(_, _, _, ServerApplicationKey)
    ),

    not intruder_knows(ServerApplicationKey).

test_intruder_cannot_learn_server_application_key :-
    tls13_security_exchange(
        exchange(_,_,_,_,EncryptedRequest,EncryptedResponse)
    ),
    intruder_knows(EncryptedRequest),
    intruder_knows(EncryptedResponse),
    tls13_security_keys(
        keys(_, _, _, ServerApplicationKey)
    ),
    not intruder_knows(ServerApplicationKey).

% --------------------------------------------------
% Test 22: Mallory cannot learn the client application key
% --------------------------------------------------

test_intruder_cannot_learn_client_application_key :-

    tls13_security_exchange(
        exchange(
            _,
            _,
            _,
            _,
            EncryptedRequest,
            EncryptedResponse
        )
    ),

    % Mallory observes both application ciphertexts.
    intruder_knows(EncryptedRequest),
    intruder_knows(EncryptedResponse),

    % Mallory cannot derive the client application key.
    tls13_security_keys(
        keys(_, _, ClientApplicationKey, _)
    ),

    not intruder_knows(ClientApplicationKey).

% --------------------------------------------------
% mTLS Step 1: Construct the client certificate
% --------------------------------------------------

test_client_certificate_construction :-

    certificate(
        client,
        client_pk,
        ca,
        ClientCertificate
    ),

    ClientCertificate =
        cat(
            client,
            client_pk,
            enc(
                hash(client, client_pk),
                privk(ca)
            )
        ).

% --------------------------------------------------
% mTLS Step 2: Construct client CertificateVerify
% --------------------------------------------------

test_client_certificate_verify_construction :-

    ClientTranscript =
        client_auth_transcript(test_client_transcript),

    certificate_verify(
        ClientTranscript,
        client_sk,
        ClientCertificateVerify
    ),

    ClientCertificateVerify =
        enc(hash(ClientTranscript), client_sk).

% --------------------------------------------------
% Run all tests
% --------------------------------------------------

test_tls13_security :-

    test_honest_server_authentication,
    test_public_dh_observation,
    test_handshake_key_secrecy,
    test_application_key_secrecy,
    test_encrypted_server_flight_protection,
    test_reject_forged_certificate_verify,
    test_reject_modified_finished,
    test_reject_mallory_certificate,
    test_client_completes_handshake,
    test_client_finished_contents,
    test_reject_forged_client_handshake,
    test_reject_modified_client_handshake.

?- test_tls13_security.