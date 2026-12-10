% Tests for the CPSA S1 trace-shape extension.
%
% Load:
%   tls13_terms.pl
%   tls13_intruder.pl
%   tls13_agreement_cpsa_s1_dh_mitm.pl
%   tls13_agreement_cpsa_s1_dh_mitm_appdata.pl
%   tls13_agreement_cpsa_s1_dh_mitm_appdata_s1.pl
%   this file

% Keep network_message/1 defined when loading the intruder model.
network_message(no_global_payloads_in_this_test).

s1_trusted_ca(ca).

s1_ca_issued_certificate(
    ca, server, server_pk, cert_token_s1
).

s1_authorized_signature(
    server, server_pk,
    cr_s1, sr_s1,
    exp(gen, client_x_s1),
    exp(gen, server_y_s1),
    cert_token_s1,
    sig_token_s1
).

% --------------------------------------------------
% 1. Honest CPSA-shaped S1 trace correspondence
% --------------------------------------------------

test_s1_cpsa_trace_correspondence_honest :-
    s1_client_start(
        client_s1_run, cr_s1, client_x_s1,
        ClientHello, ClientState
    ),

    s1_server_start(
        server_s1_run, ClientHello, sr_s1, server_y_s1,
        server, server_pk, ca,
        ServerHello, EncryptedServerFlight, ServerState, _ServerEvent
    ),

    % Client strand: authenticate server, send ClientFinished and request.
    s1_client_send_request(
        ClientState,
        ServerHello,
        EncryptedServerFlight,
        server, server_pk, ca,
        s1_request,
        EncryptedClientFinished,
        EncryptedRequest,
        ClientRequestEvent
    ),

    % Server strand prefix: accept ClientFinished and receive that request.
    s1_server_receive_request(
        ServerState,
        EncryptedClientFinished,
        EncryptedRequest,
        s1_request,
        ServerRequestEvent
    ),

    % The server response is needed for the client's final receive event.
    s1_server_send_response_after_request(
        ServerState,
        EncryptedClientFinished,
        EncryptedRequest,
        s1_request,
        ServerRequestEvent,
        s1_response,
        EncryptedResponse
    ),

    s1_client_receive_response(
        ClientState,
        ServerHello,
        EncryptedServerFlight,
        server, server_pk, ca,
        EncryptedResponse,
        s1_response,
        ClientFinalEvent
    ),

    s1_client_full_appdata_trace(
        ClientRequestEvent,
        ClientFinalEvent,
        ClientS1Trace
    ),

    s1_cpsa_s1_correspondence(
        ClientS1Trace,
        ServerRequestEvent
    ).

% --------------------------------------------------
% 2. Reject a server event with a different request
% --------------------------------------------------

test_s1_cpsa_trace_correspondence_rejects_different_request :-
    s1_client_start(
        client_s1_mismatch_run, cr_s1, client_x_s1,
        ClientHello, ClientState
    ),

    s1_server_start(
        server_s1_mismatch_run, ClientHello, sr_s1, server_y_s1,
        server, server_pk, ca,
        ServerHello, EncryptedServerFlight, ServerState, _ServerEvent
    ),

    s1_client_send_request(
        ClientState,
        ServerHello,
        EncryptedServerFlight,
        server, server_pk, ca,
        s1_request,
        EncryptedClientFinished,
        EncryptedRequest,
        ClientRequestEvent
    ),

    s1_server_receive_request(
        ServerState,
        EncryptedClientFinished,
        EncryptedRequest,
        s1_request,
        ServerRequestEvent
    ),

    s1_server_send_response_after_request(
        ServerState,
        EncryptedClientFinished,
        EncryptedRequest,
        s1_request,
        ServerRequestEvent,
        s1_response,
        EncryptedResponse
    ),

    s1_client_receive_response(
        ClientState,
        ServerHello,
        EncryptedServerFlight,
        server, server_pk, ca,
        EncryptedResponse,
        s1_response,
        ClientFinalEvent
    ),

    s1_client_full_appdata_trace(
        ClientRequestEvent,
        ClientFinalEvent,
        ClientS1Trace
    ),

    s1_session_keys_from_secret(
        cr_s1, sr_s1,
        dh_secret(client_x_s1, server_y_s1),
        keys(_, _, ClientApplicationKey, _)
    ),

    WrongEncryptedRequest = enc(different_request, ClientApplicationKey),

    WrongServerRequestEvent =
        server_received_request(
            server_s1_mismatch_run,
            cr_s1, sr_s1,
            exp(gen, client_x_s1),
            exp(gen, server_y_s1),
            server, server_pk, ca,
            WrongEncryptedRequest
        ),

    not s1_cpsa_s1_correspondence(
        ClientS1Trace,
        WrongServerRequestEvent
    ).

% --------------------------------------------------
% 3. Run S1 trace-shape tests
% --------------------------------------------------

test_tls13_cpsa_s1_dh_mitm_appdata_s1_all :-
    test_s1_cpsa_trace_correspondence_honest,
    test_s1_cpsa_trace_correspondence_rejects_different_request.

?- test_tls13_cpsa_s1_dh_mitm_appdata_s1_all.
