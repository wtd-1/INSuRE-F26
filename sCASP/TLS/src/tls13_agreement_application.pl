% TLS 1.3 agreement model: application-data exchange
% Load after tls13_terms.pl, tls13_roles.pl, tls13_agreement.pl,
% and tls13_agreement_state.pl.
%
% Symbolic application-data abstraction only; no TLS record framing,
% sequence numbers, AEAD nonces, or concrete AEAD implementation.

agreement_client_send_application_request(
    client_state(_RunID, CR, SR, CX, SY,
                 _Server, _ServerPK, _CA,
                 _ServerTranscript, _ServerFinished,
                 _EncryptedClientFinished),
    Request,
    enc(Request, ClientApplicationKey)
) :-
    tls13_session_keys(
        CR, SR, CX, SY,
        keys(_, _, ClientApplicationKey, _)
    ).

agreement_server_receive_application_request(
    server_handshake_state(
        server_state(_RunID, CR, SR, CX, SY,
                     _Server, _ServerPK, _ServerSK, _CA,
                     _ServerTranscript, _ServerFinished),
        handshake_complete
    ),
    enc(Request, ClientApplicationKey),
    Request
) :-
    tls13_session_keys(
        CR, SR, CX, SY,
        keys(_, _, ClientApplicationKey, _)
    ).

agreement_server_send_application_response(
    server_handshake_state(
        server_state(_RunID, CR, SR, CX, SY,
                     _Server, _ServerPK, _ServerSK, _CA,
                     _ServerTranscript, _ServerFinished),
        handshake_complete
    ),
    Response,
    enc(Response, ServerApplicationKey)
) :-
    tls13_session_keys(
        CR, SR, CX, SY,
        keys(_, _, _, ServerApplicationKey)
    ).

agreement_client_receive_application_response(
    client_state(_RunID, CR, SR, CX, SY,
                 _Server, _ServerPK, _CA,
                 _ServerTranscript, _ServerFinished,
                 _EncryptedClientFinished),
    enc(Response, ServerApplicationKey),
    Response
) :-
    tls13_session_keys(
        CR, SR, CX, SY,
        keys(_, _, _, ServerApplicationKey)
    ).

agreement_application_exchange(
    ClientState,
    CompletedServerState,
    Request,
    Response,
    EncryptedRequest,
    EncryptedResponse
) :-
    agreement_client_send_application_request(
        ClientState, Request, EncryptedRequest
    ),
    agreement_server_receive_application_request(
        CompletedServerState, EncryptedRequest, Request
    ),
    agreement_server_send_application_response(
        CompletedServerState, Response, EncryptedResponse
    ),
    agreement_client_receive_application_response(
        ClientState, EncryptedResponse, Response
    ).
