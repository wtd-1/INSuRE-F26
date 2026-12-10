% CPSA S1 counterexample-search overlay.
%
% Load after the existing TLS 1.3 S1 model files and the assumptions overlay.
% This file leaves all existing models unchanged.
%
% The search is deliberately a finite, symbolic fixture. It asks whether
% the supplied complete client trace can be constructed while no executable
% server prefix (server start + ClientFinished acceptance + request receipt)
% can be derived for that trace.

% ------------------------------------------------------------
% 1. Does an executable server prefix exist for this client trace?
% ------------------------------------------------------------
%
% Unlike s1_cpsa_s1_correspondence/2, this predicate does not merely unify
% event terms. It reconstructs a server role execution and requires the
% server to validate ClientFinished and decrypt the exact request.

s1_cpsa_server_prefix_exists(
    client_s1_trace(
        client_sent_request(
            _ClientRun, CR, SR,
            ClientDHPublic, ServerDHPublic,
            Server, ServerPK, CA,
            EncryptedClientFinished,
            EncryptedRequest
        ),
        client_received_response(
            _ClientRun, CR, SR,
            ClientDHPublic, ServerDHPublic,
            Server, ServerPK, CA,
            _Response
        )
    )
) :-
    ClientHello = cat(CR, ClientDHPublic),
    ServerDHPublic = exp(gen, ServerExponent),

    s1_server_start(
        counterexample_search_server_run,
        ClientHello,
        SR,
        ServerExponent,
        Server,
        ServerPK,
        CA,
        ServerHello,
        _EncryptedServerFlight,
        ServerState,
        _ServerHandshakeEvent
    ),

    ServerHello = cat(SR, ServerDHPublic),

    s1_server_receive_request(
        ServerState,
        EncryptedClientFinished,
        EncryptedRequest,
        _Request,
        ServerRequestEvent
    ),

    ServerRequestEvent =
        server_received_request(
            counterexample_search_server_run,
            CR, SR,
            ClientDHPublic, ServerDHPublic,
            Server, ServerPK, CA,
            EncryptedRequest
        ).

% ------------------------------------------------------------
% 2. Counterexample condition
% ------------------------------------------------------------
%
% A counterexample is a complete client trace satisfying the CPSA
% assumptions for which the executable server prefix above cannot be
% derived. The trace is ground before the negated existence test is called.

s1_cpsa_s1_counterexample(ClientTrace) :-
    s1_cpsa_client_trace_candidate(ClientTrace),
    not s1_cpsa_server_prefix_exists(ClientTrace).
