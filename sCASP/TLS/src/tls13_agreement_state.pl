% ==========================================================
% TLS 1.3 agreement model: explicit server handshake state
%
% Load after:
%   src/tls13_terms.pl
%   src/tls13_roles.pl
%   src/tls13_agreement.pl
%
% Scope:
% - Models the server's handshake-stage transition when it
%   receives ClientFinished.
% - A valid first ClientFinished moves the server from
%   waiting_for_client_finished to handshake_complete.
% - No transition is defined from handshake_complete, so a
%   duplicate delivery cannot be accepted by this state machine.
% - This does not model TLS record sequence numbers, record-layer
%   replay handling, or a complete network/interleaving model.
% ==========================================================

% Wrap the existing cryptographic/session state in an explicit
% protocol-stage state. The initial stage is waiting for the
% client's Finished message.
agreement_server_handshake_initial_state(
    ServerState,
    server_handshake_state(ServerState, waiting_for_client_finished)
).

% The only successful transition consumes ClientFinished while
% the server is waiting for it. The existing predicate performs
% the symbolic Finished verification and session binding.
agreement_server_handshake_transition(
    server_handshake_state(ServerState, waiting_for_client_finished),
    ReceivedEncryptedClientFinished,
    server_handshake_state(ServerState, handshake_complete),
    ServerEvent
) :-
    agreement_server_accept_client_finished(
        ServerState,
        ReceivedEncryptedClientFinished,
        ServerEvent
    ).

% Intentionally no transition clause exists for:
%   server_handshake_state(ServerState, handshake_complete)
% This makes the completed state terminal for this handshake step.
