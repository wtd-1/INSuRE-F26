% Tests for the CPSA S1 assumptions overlay.
%
% Load order:
%   tls13_terms.pl
%   tls13_intruder.pl
%   tls13_agreement_cpsa_s1_dh_mitm.pl
%   tls13_agreement_cpsa_s1_dh_mitm_appdata.pl
%   tls13_agreement_cpsa_s1_dh_mitm_appdata_s1.pl
%   tls13_agreement_cpsa_s1_assumptions.pl
%   this file
%
% These are bounded fixture tests. They do not prove universal CPSA
% injective agreement.

% Keep network_message/1 defined for the intruder model.
network_message(no_global_payloads_in_this_test).

s1_trusted_ca(ca).
s1_ca_issued_certificate(ca, server, server_pk, cert_token_s1_assumptions).

s1_authorized_signature(
    server, server_pk,
    cr_s1_assumptions, sr_s1_assumptions,
    exp(gen, client_x_s1_assumptions),
    exp(gen, server_y_s1_assumptions),
    cert_token_s1_assumptions,
    sig_token_s1_assumptions
).

% CPSA freshness attestations for the positive client run.
s1_cpsa_client_random_fresh(
    cr_s1_assumptions, client_s1_assumptions_run
).
s1_cpsa_client_exponent_fresh(
    client_x_s1_assumptions, client_s1_assumptions_run
).

% --------------------------------------------------
% 1. Positive S1 witness with all CPSA assumptions
% --------------------------------------------------

test_s1_cpsa_assumptions_positive_witness :-
    s1_client_start(
        client_s1_assumptions_run,
        cr_s1_assumptions,
        client_x_s1_assumptions,
        ClientHello,
        ClientState
    ),

    s1_server_start(
        server_s1_assumptions_run,
        ClientHello,
        sr_s1_assumptions,
        server_y_s1_assumptions,
        server, server_pk, ca,
        ServerHello,
        EncryptedServerFlight,
        ServerState,
        _ServerHandshakeEvent
    ),

    s1_client_send_request(
        ClientState,
        ServerHello,
        EncryptedServerFlight,
        server, server_pk, ca,
        s1_request_assumptions,
        EncryptedClientFinished,
        EncryptedRequest,
        ClientRequestEvent
    ),

    s1_server_receive_request(
        ServerState,
        EncryptedClientFinished,
        EncryptedRequest,
        s1_request_assumptions,
        ServerRequestEvent
    ),

    s1_server_send_response_after_request(
        ServerState,
        EncryptedClientFinished,
        EncryptedRequest,
        s1_request_assumptions,
        ServerRequestEvent,
        s1_response_assumptions,
        EncryptedResponse
    ),

    s1_client_receive_response(
        ClientState,
        ServerHello,
        EncryptedServerFlight,
        server, server_pk, ca,
        EncryptedResponse,
        s1_response_assumptions,
        ClientFinalEvent
    ),

    s1_client_full_appdata_trace(
        ClientRequestEvent,
        ClientFinalEvent,
        ClientS1Trace
    ),

    s1_cpsa_s1_goal(ClientS1Trace, ServerRequestEvent).

% --------------------------------------------------
% 2. Missing freshness attestation blocks qualification
% --------------------------------------------------

test_s1_cpsa_missing_freshness_rejected :-
    not s1_cpsa_client_freshness(
        client_run_without_freshness,
        cr_without_freshness,
        client_x_without_freshness
    ).

% --------------------------------------------------
% 3. Server private-key compromise violates non-compromise
% --------------------------------------------------

test_s1_cpsa_server_private_key_compromise_rejected :-
    not s1_cpsa_noncompromise_under_knowledge(
        server_pk, ca, [invk(server_pk)]
    ).

% --------------------------------------------------
% 4. CA private-key compromise violates non-compromise
% --------------------------------------------------

test_s1_cpsa_ca_private_key_compromise_rejected :-
    not s1_cpsa_noncompromise_under_knowledge(
        server_pk, ca, [privk(ca)]
    ).

% --------------------------------------------------
% 5. Run the complete assumptions-overlay fixture
% --------------------------------------------------

test_tls13_cpsa_s1_assumptions_all :-
    test_s1_cpsa_assumptions_positive_witness,
    test_s1_cpsa_missing_freshness_rejected,
    test_s1_cpsa_server_private_key_compromise_rejected,
    test_s1_cpsa_ca_private_key_compromise_rejected.

?- test_tls13_cpsa_s1_assumptions_all.
