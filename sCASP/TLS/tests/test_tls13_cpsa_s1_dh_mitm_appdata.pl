% Tests for the TLS 1.3 CPSA S1 application-data extension.
%
% Load:
%   tls13_terms.pl
%   tls13_intruder.pl
%   tls13_agreement_cpsa_s1_dh_mitm.pl
%   tls13_agreement_cpsa_s1_dh_mitm_appdata.pl
%   this file

% --------------------------------------------------
% 1. Authentication fixtures
% --------------------------------------------------

% Sentinel fact keeps network_message/1 defined when the intruder model is loaded.
network_message(no_global_payloads_in_this_test).

s1_trusted_ca(ca).

s1_ca_issued_certificate(
    ca, server, server_pk, cert_token_app
).

s1_authorized_signature(
    server, server_pk,
    cr_app, sr_app,
    exp(gen, client_x_app),
    exp(gen, server_y_app),
    cert_token_app,
    sig_token_app
).

% --------------------------------------------------
% 2. Honest application-data exchange
% --------------------------------------------------

test_s1_appdata_honest_exchange :-
    s1_client_start(
        client_app_run, cr_app, client_x_app,
        ClientHello, ClientState
    ),

    s1_server_start(
        server_app_run, ClientHello, sr_app, server_y_app,
        server, server_pk, ca,
        ServerHello, EncryptedServerFlight, ServerState, _ServerEvent
    ),

    s1_client_send_request(
        ClientState,
        ServerHello,
        EncryptedServerFlight,
        server, server_pk, ca,
        application_request,
        EncryptedClientFinished,
        EncryptedRequest,
        _ClientRequestEvent
    ),

    s1_server_receive_request(
        ServerState,
        EncryptedClientFinished,
        EncryptedRequest,
        application_request,
        ServerRequestEvent
    ),

    s1_server_send_response_after_request(
        ServerState,
        EncryptedClientFinished,
        EncryptedRequest,
        application_request,
        ServerRequestEvent,
        application_response,
        EncryptedResponse
    ),

    s1_client_receive_response(
        ClientState,
        ServerHello,
        EncryptedServerFlight,
        server, server_pk, ca,
        EncryptedResponse,
        application_response,
        ClientFinalEvent
    ),

    s1_appdata_correspondence(
        ClientFinalEvent,
        ServerRequestEvent
    ).

% --------------------------------------------------
% 3. Reject an invalid ClientFinished
% --------------------------------------------------

test_s1_appdata_rejects_invalid_client_finished :-
    s1_client_start(
        client_bad_finished_run, cr_app, client_x_app,
        ClientHello, _ClientState
    ),

    s1_server_start(
        server_bad_finished_run, ClientHello, sr_app, server_y_app,
        server, server_pk, ca,
        _ServerHello, _EncryptedServerFlight, ServerState, _ServerEvent
    ),

    not s1_server_accept_client_finished(
        ServerState,
        enc(forged_client_finished, forged_key)
    ).

% --------------------------------------------------
% 4. Reject application data encrypted with SAK
% --------------------------------------------------

test_s1_appdata_rejects_wrong_application_key :-
    s1_client_start(
        client_wrong_key_run, cr_app, client_x_app,
        ClientHello, _ClientState
    ),

    s1_server_start(
        server_wrong_key_run, ClientHello, sr_app, server_y_app,
        server, server_pk, ca,
        _ServerHello, _EncryptedServerFlight, ServerState, _ServerEvent
    ),

    s1_session_keys_from_secret(
        cr_app, sr_app,
        dh_secret(client_x_app, server_y_app),
        keys(ClientHandshakeKey, _, ClientApplicationKey,
             ServerApplicationKey)
    ),

    Transcript =
        transcript(
            cat(cr_app, exp(gen, client_x_app)),
            cat(sr_app, exp(gen, server_y_app)),
            cert_token_app,
            sig_token_app
        ),

    server_finished(
        Transcript,
        _ServerHandshakeKey,
        ServerFinished
    ),

    client_finished(
        Transcript,
        ServerFinished,
        ClientHandshakeKey,
        ClientFinished
    ),

    EncryptedClientFinished =
        enc(ClientFinished, ClientHandshakeKey),

    not s1_server_receive_request(
        ServerState,
        EncryptedClientFinished,
        enc(application_request, ServerApplicationKey),
        _Request,
        _Event
    ),

    ClientApplicationKey \= ServerApplicationKey.

% --------------------------------------------------
% 5. A response cannot be sent before request receipt
% --------------------------------------------------

test_s1_appdata_response_requires_request_receipt :-
    s1_client_start(
        client_no_request_run, cr_app, client_x_app,
        ClientHello, _ClientState
    ),

    s1_server_start(
        server_no_request_run, ClientHello, sr_app, server_y_app,
        server, server_pk, ca,
        _ServerHello, _EncryptedServerFlight, ServerState, _ServerEvent
    ),

    s1_session_keys_from_secret(
        cr_app, sr_app,
        dh_secret(client_x_app, server_y_app),
        keys(ClientHandshakeKey, _, _, _)
    ),

    Transcript =
        transcript(
            cat(cr_app, exp(gen, client_x_app)),
            cat(sr_app, exp(gen, server_y_app)),
            cert_token_app,
            sig_token_app
        ),

    server_finished(Transcript, SHK, ServerFinished),
    client_finished(Transcript, ServerFinished,
                    ClientHandshakeKey, ClientFinished),

    EncryptedClientFinished =
        enc(ClientFinished, ClientHandshakeKey),

    not s1_server_send_response_after_request(
        ServerState,
        EncryptedClientFinished,
        enc(forged_request, forged_application_key),
        forged_request,
        _ServerRequestEvent,
        application_response,
        _EncryptedResponse
    ).

% --------------------------------------------------
% 6. Run tests
% --------------------------------------------------

test_tls13_cpsa_s1_dh_mitm_appdata_all :-
    test_s1_appdata_honest_exchange,
    test_s1_appdata_rejects_invalid_client_finished,
    test_s1_appdata_rejects_wrong_application_key,
    test_s1_appdata_response_requires_request_receipt.

?- test_tls13_cpsa_s1_dh_mitm_appdata_all.
