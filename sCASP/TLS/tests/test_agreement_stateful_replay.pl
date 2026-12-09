% ==========================================================
% Tests for explicit server handshake-state progression
%
% Load in this order:
%   src/tls13_terms.pl
%   src/tls13_roles.pl
%   src/tls13_agreement.pl
%   src/tls13_intruder_agreement.pl
%   src/tls13_agreement_state.pl
%   this test file
%
% The duplicate test feeds the output state from the first
% successful transition into a second transition attempt.
% This is a state-transition test, not two calls against the
% same stateless server_state.
% ==========================================================

agreement_trusted_ca(ca).
agreement_server_key_pair(server_pk, server_sk).

% One valid ClientFinished is accepted and advances the server
% from waiting_for_client_finished to handshake_complete.
test_stateful_first_client_finished_accepted :-
    agreement_honest_session(
        run_stateful,
        cr_stateful, sr_stateful,
        client_x_stateful, server_y_stateful,
        server, server_pk, server_sk, ca,
        ClientState, ServerState
    ),
    agreement_client_completion(
        ClientState, _ClientEvent, ClientFinished
    ),
    agreement_server_handshake_initial_state(
        ServerState, WaitingState
    ),
    ExpectedServerEvent =
        server_completed(
            run_stateful,
            cr_stateful, sr_stateful,
            client_x_stateful, server_y_stateful,
            server, server_pk, ca
        ),
    agreement_server_handshake_transition(
        WaitingState,
        ClientFinished,
        CompletedState,
        ExpectedServerEvent
    ),
    CompletedState =
        server_handshake_state(ServerState, handshake_complete).

% A duplicate of the exact same valid ClientFinished is rejected
% when delivered after the first transition has completed.
test_stateful_duplicate_client_finished_rejected :-
    agreement_honest_session(
        run_duplicate,
        cr_duplicate, sr_duplicate,
        client_x_duplicate, server_y_duplicate,
        server, server_pk, server_sk, ca,
        ClientState, ServerState
    ),
    agreement_client_completion(
        ClientState, _ClientEvent, ClientFinished
    ),
    agreement_server_handshake_initial_state(
        ServerState, WaitingState
    ),
    ExpectedServerEvent =
        server_completed(
            run_duplicate,
            cr_duplicate, sr_duplicate,
            client_x_duplicate, server_y_duplicate,
            server, server_pk, ca
        ),
    agreement_server_handshake_transition(
        WaitingState,
        ClientFinished,
        CompletedState,
        ExpectedServerEvent
    ),
    CompletedState =
        server_handshake_state(ServerState, handshake_complete),
    % All arguments are ground here. Negation checks that no
    % second transition is available from the completed state.
    not agreement_server_handshake_transition(
        CompletedState,
        ClientFinished,
        CompletedState,
        ExpectedServerEvent
    ).

% Mallory replays B's exact ClientFinished to A. A's stateful
% transition must reject it because the Finished is bound to B.
test_stateful_cross_session_replay_rejected :-
    agreement_honest_session(
        run_state_a,
        cr_a, sr_a, client_x_a, server_y_a,
        server, server_pk, server_sk, ca,
        _ClientStateA, ServerStateA
    ),
    agreement_honest_session(
        run_state_b,
        cr_b, sr_b, client_x_b, server_y_b,
        server, server_pk, server_sk, ca,
        ClientStateB, _ServerStateB
    ),
    agreement_client_completion(
        ClientStateB, _ClientEventB, ClientFinishedB
    ),
    agreement_intruder_replays_client_finished(
        run_state_b, run_state_a, ClientStateB, ClientFinishedB
    ),
    agreement_server_handshake_initial_state(
        ServerStateA, WaitingStateA
    ),
    ExpectedServerEventA =
        server_completed(
            run_state_a,
            cr_a, sr_a, client_x_a, server_y_a,
            server, server_pk, ca
        ),
    not agreement_server_handshake_transition(
        WaitingStateA,
        ClientFinishedB,
        server_handshake_state(ServerStateA, handshake_complete),
        ExpectedServerEventA
    ).

% Run all stateful checks.
test_agreement_stateful_replay_all :-
    test_stateful_first_client_finished_accepted,
    test_stateful_duplicate_client_finished_rejected,
    test_stateful_cross_session_replay_rejected.

?- test_agreement_stateful_replay_all.
