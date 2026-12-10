% CPSA S1 trace-shape extension for the TLS 1.3 appdata model.
%
% Load after:
%   tls13_terms.pl
%   tls13_intruder.pl
%   tls13_agreement_cpsa_s1_dh_mitm.pl
%   tls13_agreement_cpsa_s1_dh_mitm_appdata.pl
%
% This file groups the two client application-data events that form the
% full client-side S1 strand prefix: request send, then response receive.
% It then relates that client trace to the server prefix ending at request
% receipt. This is a trace-shape correspondence relation, not by itself a
% universally quantified proof of injective agreement.

% --------------------------------------------------
% 1. Assemble the client's application-data trace
% --------------------------------------------------

s1_client_full_appdata_trace(
    client_sent_request(
        ClientRun, CR, SR,
        ClientDHPublic, ServerDHPublic,
        Server, ServerPK, CA,
        EncryptedClientFinished,
        EncryptedRequest
    ),
    client_received_response(
        ClientRun, CR, SR,
        ClientDHPublic, ServerDHPublic,
        Server, ServerPK, CA,
        Response
    ),
    client_s1_trace(
        client_sent_request(
            ClientRun, CR, SR,
            ClientDHPublic, ServerDHPublic,
            Server, ServerPK, CA,
            EncryptedClientFinished,
            EncryptedRequest
        ),
        client_received_response(
            ClientRun, CR, SR,
            ClientDHPublic, ServerDHPublic,
            Server, ServerPK, CA,
            Response
        )
    )
).

% --------------------------------------------------
% 2. Match the client S1 trace to the server prefix
% --------------------------------------------------

% CPSA S1: the client's full application-data trace corresponds to a
% server trace that has received the same encrypted request. The server
% need not have sent its application response for this prefix.
s1_cpsa_s1_correspondence(
    client_s1_trace(
        client_sent_request(
            _ClientRun, CR, SR,
            ClientDHPublic, ServerDHPublic,
            Server, ServerPK, CA,
            _EncryptedClientFinished,
            EncryptedRequest
        ),
        client_received_response(
            _ClientRun, CR, SR,
            ClientDHPublic, ServerDHPublic,
            Server, ServerPK, CA,
            _Response
        )
    ),
    server_received_request(
        _ServerRun, CR, SR,
        ClientDHPublic, ServerDHPublic,
        Server, ServerPK, CA,
        EncryptedRequest
    )
).
