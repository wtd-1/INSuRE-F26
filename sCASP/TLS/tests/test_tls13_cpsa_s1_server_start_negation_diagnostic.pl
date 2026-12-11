% Bounded CPSA S1 counterexample search.
%
% Load order:
%   tls13_terms.pl
%   tls13_intruder.pl
%   tls13_agreement_cpsa_s1_dh_mitm.pl
%   tls13_agreement_cpsa_s1_dh_mitm_appdata.pl
%   tls13_agreement_cpsa_s1_dh_mitm_appdata_s1.pl
%   tls13_agreement_cpsa_s1_assumptions.pl
%   tls13_agreement_cpsa_s1_counterexample.pl
%   this file
%
% Query interpretation:
%   - An answer model containing s1_cpsa_s1_counterexample/1 is a
%     counterexample candidate for this finite fixture.
%   - "No models" means no counterexample was found for this fixture.
%   - It is NOT a universal CPSA proof. Freshness remains supplied by
%     environment attestations, and this is one bounded symbolic session.

network_message(no_global_payloads_in_this_test).

s1_trusted_ca(ca).
s1_ca_issued_certificate(
    ca, server, server_pk, cert_token_s1_counterexample
).

s1_authorized_signature(
    server, server_pk,
    cr_s1_counterexample, sr_s1_counterexample,
    exp(gen, client_x_s1_counterexample),
    exp(gen, server_y_s1_counterexample),
    cert_token_s1_counterexample,
    sig_token_s1_counterexample
).

s1_cpsa_client_random_fresh(
    cr_s1_counterexample, client_s1_counterexample_run
).
s1_cpsa_client_exponent_fresh(
    client_x_s1_counterexample, client_s1_counterexample_run
).

% Build a complete client trace without directly calling
% s1_server_receive_request/5. The response ciphertext is formed with the
% client's derived server-application-key term. The counterexample query
% then independently asks whether a server prefix can be reconstructed.

s1_cpsa_client_trace_candidate(ClientS1Trace) :-
    s1_client_start(
        client_s1_counterexample_run,
        cr_s1_counterexample,
        client_x_s1_counterexample,
        ClientHello,
        ClientState
    ),

    s1_server_start(
        handshake_server_run_for_candidate,
        ClientHello,
        sr_s1_counterexample,
        server_y_s1_counterexample,
        server,
        server_pk,
        ca,
        ServerHello,
        EncryptedServerFlight,
        _ServerState,
        _ServerHandshakeEvent
    ),

    s1_client_send_request(
        ClientState,
        ServerHello,
        EncryptedServerFlight,
        server,
        server_pk,
        ca,
        s1_request_counterexample,
        EncryptedClientFinished,
        EncryptedRequest,
        ClientRequestEvent
    ),

    s1_dh_client_shared(
        client_x_s1_counterexample,
        exp(gen, server_y_s1_counterexample),
        SharedSecret
    ),

    s1_session_keys_from_secret(
        cr_s1_counterexample,
        sr_s1_counterexample,
        SharedSecret,
        keys(_, _, _, ServerApplicationKey)
    ),

    EncryptedResponse =
        enc(s1_response_counterexample, ServerApplicationKey),

    s1_client_receive_response(
        ClientState,
        ServerHello,
        EncryptedServerFlight,
        server,
        server_pk,
        ca,
        EncryptedResponse,
        s1_response_counterexample,
        ClientFinalEvent
    ),

    s1_client_full_appdata_trace(
        ClientRequestEvent,
        ClientFinalEvent,
        ClientS1Trace
    ),

    s1_cpsa_client_assumptions(
        client_s1_counterexample_run,
        cr_s1_counterexample,
        client_x_s1_counterexample,
        server_pk,
        ca
    ).

?- s1_cpsa_client_trace_candidate(ClientTrace),

   ClientTrace =
       client_s1_trace(
           client_sent_request(
               _ClientRun, CR, SR,
               ClientDHPublic, ServerDHPublic,
               Server, ServerPK, CA,
               _EncryptedClientFinished,
               _EncryptedRequest
           ),
           client_received_response(
               _ClientRun, CR, SR,
               ClientDHPublic, ServerDHPublic,
               Server, ServerPK, CA,
               _Response
           )
       ),

   ServerDHPublic = exp(gen, ServerExponent),
   ClientHello = cat(CR, ClientDHPublic),

   not s1_server_start(
       counterexample_search_server_run,
       ClientHello,
       SR,
       ServerExponent,
       Server,
       ServerPK,
       CA,
       _ServerHello,
       _EncryptedServerFlight,
       _ServerState,
       _ServerHandshakeEvent
   ).