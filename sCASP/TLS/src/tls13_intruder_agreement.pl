% ==========================================================
% TLS 1.3 agreement model: replay-only intruder layer
%
% Load after:
%   src/tls13_terms.pl
%   src/tls13_roles.pl
%   src/tls13_agreement.pl
%
% Scope:
% - Mallory can observe and store a ClientFinished emitted by
%   an honest client, then replay that exact term to a server.
% - Mallory cannot construct or modify a ClientFinished here.
% - This is a bounded replay abstraction, not a full
%   Dolev-Yao network or arbitrary interleaving model.
% ==========================================================

% Mallory observes the exact ClientFinished emitted by a client.
% The client state records the message that was transmitted.
agreement_intruder_observes_client_finished(ClientState, Message) :-
    agreement_client_completion(
        ClientState, _ClientEvent, Message
    ).

% Mallory stores the observed message. Storage is represented
% relationally; no mutable state is introduced.
agreement_intruder_stores_client_finished(ClientState, Message) :-
    agreement_intruder_observes_client_finished(
        ClientState, Message
    ).

% Mallory can replay the exact stored term to a chosen run.
% SourceRunID and TargetRunID identify the originating and
% destination sessions. The predicate deliberately does not
% alter, decrypt, or re-encrypt the message.
agreement_intruder_replays_client_finished(
    SourceRunID, TargetRunID, ClientState, Message
) :-
    agreement_intruder_stores_client_finished(
        ClientState, Message
    ),
    ClientState =
        client_state(SourceRunID, _CR, _SR, _CX, _SY,
                     _Server, _ServerPK, _CA,
                     _Transcript, _Finished, Message).

% Deliver a replayed message to a server and evaluate the
% server's existing ClientFinished acceptance predicate.
agreement_intruder_replay_server_result(
    SourceRunID, TargetServerState, ClientState,
    Message, ServerEvent
) :-
    TargetServerState =
        server_state(TargetRunID, _CR, _SR, _CX, _SY,
                     _Server, _ServerPK, _ServerSK, _CA,
                     _Transcript, _Finished),
    agreement_intruder_replays_client_finished(
        SourceRunID, TargetRunID, ClientState, Message
    ),
    agreement_server_accept_client_finished(
        TargetServerState, Message, ServerEvent
    ).
