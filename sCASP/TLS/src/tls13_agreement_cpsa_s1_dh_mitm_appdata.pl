% TLS 1.3 CPSA S1 application-data extension.
%
% Requires:
%   tls13_terms.pl
%   tls13_intruder.pl
%   tls13_agreement_cpsa_s1_dh_mitm.pl
%
% Application data is represented symbolically as enc(Message, Key).
% This model is symbolic: enc/2 is not concrete TLS AEAD encryption.

% --------------------------------------------------
% 1. Client sends ClientFinished and application request
% --------------------------------------------------

s1_client_send_request(
    ClientState,
    ServerHello,
    EncryptedServerFlight,
    Server,
    ServerPK,
    CA,
    Request,
    EncryptedClientFinished,
    EncryptedRequest,
    ClientRequestEvent
) :-
    ClientState =
        s1_client_state(ClientRun, CR, ClientExponent, ClientDHPublic),

    ServerHello = cat(SR, ServerDHPublic),

    % Authenticate the server and construct ClientFinished.
    s1_client_complete(
        ClientState,
        ServerHello,
        EncryptedServerFlight,
        Server,
        ServerPK,
        CA,
        ClientFinished,
        _ClientCompletedEvent
    ),

    s1_dh_client_shared(
        ClientExponent,
        ServerDHPublic,
        SharedSecret
    ),

    s1_session_keys_from_secret(
        CR, SR, SharedSecret,
        keys(ClientHandshakeKey, _, ClientApplicationKey, _)
    ),

    EncryptedClientFinished =
        enc(ClientFinished, ClientHandshakeKey),

    EncryptedRequest =
        enc(Request, ClientApplicationKey),

    ClientRequestEvent =
        client_sent_request(
            ClientRun, CR, SR,
            ClientDHPublic, ServerDHPublic,
            Server, ServerPK, CA,
            EncryptedClientFinished,
            EncryptedRequest
        ).

% --------------------------------------------------
% 2. Server accepts ClientFinished
% --------------------------------------------------

s1_server_accept_client_finished(
    ServerState,
    EncryptedClientFinished
) :-
    ServerState =
        s1_server_state(
            _ServerRun, CR, SR,
            ClientDHPublic, ServerDHPublic,
            _Server, _ServerPK, _CA,
            _EncryptedServerFlight,
            FinishedTranscript,
            _StoredServerHandshakeKey
        ),

    ServerDHPublic = exp(gen, ServerExponent),

    s1_dh_server_shared(
        ServerExponent,
        ClientDHPublic,
        SharedSecret
    ),

    s1_session_keys_from_secret(
        CR, SR, SharedSecret,
        keys(ClientHandshakeKey, ServerHandshakeKey, _, _)
    ),

    server_finished(
        FinishedTranscript,
        ServerHandshakeKey,
        ServerFinished
    ),

    client_finished(
        FinishedTranscript,
        ServerFinished,
        ClientHandshakeKey,
        ExpectedClientFinished
    ),

    EncryptedClientFinished =
        enc(ExpectedClientFinished, ClientHandshakeKey).

% --------------------------------------------------
% 3. Server receives the application request
% --------------------------------------------------

s1_server_receive_request(
    ServerState,
    EncryptedClientFinished,
    EncryptedRequest,
    Request,
    ServerRequestEvent
) :-
    s1_server_accept_client_finished(
        ServerState,
        EncryptedClientFinished
    ),

    ServerState =
        s1_server_state(
            ServerRun, CR, SR,
            ClientDHPublic, ServerDHPublic,
            Server, ServerPK, CA,
            _EncryptedServerFlight,
            _FinishedTranscript,
            _ServerHandshakeKey
        ),

    ServerDHPublic = exp(gen, ServerExponent),

    s1_dh_server_shared(
        ServerExponent,
        ClientDHPublic,
        SharedSecret
    ),

    s1_session_keys_from_secret(
        CR, SR, SharedSecret,
        keys(_, _, ClientApplicationKey, _)
    ),

    EncryptedRequest =
        enc(Request, ClientApplicationKey),

    ServerRequestEvent =
        server_received_request(
            ServerRun, CR, SR,
            ClientDHPublic, ServerDHPublic,
            Server, ServerPK, CA,
            EncryptedRequest
        ).

% --------------------------------------------------
% 4. Server sends a response after receiving a request
% --------------------------------------------------

% The request event is an explicit prerequisite. This preserves the
% CPSA role ordering: server point 4 (request receive) precedes response.
% The SAK is derived from this server run's own DH state, not constants.
s1_server_send_response_after_request(
    ServerState,
    EncryptedClientFinished,
    EncryptedRequest,
    Request,
    ServerRequestEvent,
    Response,
    EncryptedResponse
) :-
    % Re-run request acceptance rather than trusting a caller-supplied
    % event term. Successful request decryption is a real prerequisite.
    s1_server_receive_request(
        ServerState,
        EncryptedClientFinished,
        EncryptedRequest,
        Request,
        ServerRequestEvent
    ),

    ServerState =
        s1_server_state(
            ServerRun, CR, SR,
            ClientDHPublic, ServerDHPublic,
            Server, ServerPK, CA,
            _EncryptedServerFlight,
            _FinishedTranscript,
            _StoredServerHandshakeKey
        ),

    ServerRequestEvent =
        server_received_request(
            ServerRun, CR, SR,
            ClientDHPublic, ServerDHPublic,
            Server, ServerPK, CA,
            _EncryptedRequest
        ),

    ServerDHPublic = exp(gen, ServerExponent),

    s1_dh_server_shared(
        ServerExponent,
        ClientDHPublic,
        SharedSecret
    ),

    s1_session_keys_from_secret(
        CR, SR, SharedSecret,
        keys(_, _, _, ServerApplicationKey)
    ),

    EncryptedResponse =
        enc(Response, ServerApplicationKey).

% --------------------------------------------------
% 5. Client receives an application response
% --------------------------------------------------

s1_client_receive_response(
    ClientState,
    ServerHello,
    EncryptedServerFlight,
    Server,
    ServerPK,
    CA,
    EncryptedResponse,
    Response,
    ClientFinalEvent
) :-
    ClientState =
        s1_client_state(ClientRun, CR, ClientExponent, ClientDHPublic),

    ServerHello = cat(SR, ServerDHPublic),

    s1_client_complete(
        ClientState,
        ServerHello,
        EncryptedServerFlight,
        Server,
        ServerPK,
        CA,
        _ClientFinished,
        _ClientCompletedEvent
    ),

    s1_dh_client_shared(
        ClientExponent,
        ServerDHPublic,
        SharedSecret
    ),

    s1_session_keys_from_secret(
        CR, SR, SharedSecret,
        keys(_, _, _, ServerApplicationKey)
    ),

    EncryptedResponse =
        enc(Response, ServerApplicationKey),

    ClientFinalEvent =
        client_received_response(
            ClientRun, CR, SR,
            ClientDHPublic, ServerDHPublic,
            Server, ServerPK, CA,
            Response
        ).

% --------------------------------------------------
% 6. CPSA S1 correspondence
% --------------------------------------------------

% Client point 5 corresponds to server point 4. The server need not
% have sent its response for this prefix correspondence.
s1_appdata_correspondence(
    client_received_response(
        _ClientRun, CR, SR,
        ClientDHPublic, ServerDHPublic,
        Server, ServerPK, CA,
        _Response
    ),
    server_received_request(
        _ServerRun, CR, SR,
        ClientDHPublic, ServerDHPublic,
        Server, ServerPK, CA,
        _EncryptedRequest
    )
).
