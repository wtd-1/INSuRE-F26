% Test: application request/response after a completed TLS 1.3 handshake.
% Load tls13_terms.pl, tls13_roles.pl, tls13_agreement.pl,
% tls13_agreement_state.pl, and tls13_agreement_application.pl first.

agreement_trusted_ca(ca).
agreement_server_key_pair(server_pk, server_sk).

test_agreement_application_exchange :-
    agreement_honest_session(
        run_application,
        cr_application,
        sr_application,
        client_x_application,
        server_y_application,
        server,
        server_pk,
        server_sk,
        ca,
        ClientState,
        ServerState
    ),
    agreement_client_completion(
        ClientState, _ClientCompleted, EncryptedClientFinished
    ),
    agreement_server_handshake_initial_state(
        ServerState, WaitingServerState
    ),
    agreement_server_handshake_transition(
        WaitingServerState,
        EncryptedClientFinished,
        CompletedServerState,
        _ServerCompleted
    ),
    agreement_application_exchange(
        ClientState,
        CompletedServerState,
        application_request,
        application_response,
        EncryptedRequest,
        EncryptedResponse
    ),
    EncryptedRequest = enc(application_request, _ClientApplicationKey),
    EncryptedResponse = enc(application_response, _ServerApplicationKey).

?- test_agreement_application_exchange.
