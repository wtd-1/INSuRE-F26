% ==========================================================
% Tests for the replay-only intruder layer
%
% Load in this order:
%   src/tls13_terms.pl
%   src/tls13_roles.pl
%   src/tls13_agreement.pl
%   src/tls13_intruder_agreement.pl
%   this test file
%
% The tests deliberately distinguish:
% 1. Cross-session replay: should be rejected.
% 2. Same-session duplicate acceptance: currently possible
%    because the server acceptance predicate is stateless.
% ==========================================================

agreement_trusted_ca(ca).
agreement_server_key_pair(server_pk, server_sk).

% Mallory stores B's ClientFinished and replays it to A.
% The message is observed/stored/replayed, but A must reject it.
test_intruder_cross_session_replay_rejected :-
    agreement_honest_session(
        run_a,
        cr_a, sr_a, client_x_a, server_y_a,
        server, server_pk, server_sk, ca,
        ClientStateA, ServerStateA
    ),
    agreement_honest_session(
        run_b,
        cr_b, sr_b, client_x_b, server_y_b,
        server, server_pk, server_sk, ca,
        ClientStateB, _ServerStateB
    ),
    agreement_client_completion(
        ClientStateB, _ClientEventB, ClientFinishedB
    ),
    agreement_intruder_observes_client_finished(
        ClientStateB, ClientFinishedB
    ),
    agreement_intruder_stores_client_finished(
        ClientStateB, ClientFinishedB
    ),
    agreement_intruder_replays_client_finished(
        run_b, run_a, ClientStateB, ClientFinishedB
    ),
    not agreement_server_accept_client_finished(
        ServerStateA,
        ClientFinishedB,
        server_completed(
            run_a, cr_a, sr_a, client_x_a, server_y_a,
            server, server_pk, ca
        )
    ),
    % Reverse direction must also fail.
    agreement_client_completion(
        ClientStateA, _ClientEventA, ClientFinishedA
    ),
    agreement_intruder_replays_client_finished(
        run_a, run_b, ClientStateA, ClientFinishedA
    ),
    not agreement_server_accept_client_finished(
        _ServerStateB,
        ClientFinishedA,
        server_completed(
            run_b, cr_b, sr_b, client_x_b, server_y_b,
            server, server_pk, ca
        )
    ).

% This is an intentional diagnostic test, not a security claim:
% the current server acceptance predicate has no consumed-state
% or record-sequence parameter, so the same valid term can be
% accepted repeatedly against the same server_state.
test_intruder_same_session_replay_exposes_stateless_acceptance :-
    agreement_honest_session(
        run_same,
        cr_same, sr_same, client_x_same, server_y_same,
        server, server_pk, server_sk, ca,
        ClientState, ServerState
    ),
    agreement_client_completion(
        ClientState, _ClientEvent, ClientFinished
    ),
    agreement_intruder_replays_client_finished(
        run_same, run_same, ClientState, ClientFinished
    ),
    agreement_intruder_replay_server_result(
        run_same, ServerState, ClientState,
        ClientFinished, ServerEvent1
    ),
    agreement_intruder_replay_server_result(
        run_same, ServerState, ClientState,
        ClientFinished, ServerEvent2
    ),
    ServerEvent1 = ServerEvent2.

% Run both checks.
test_agreement_intruder_replay_all :-
    test_intruder_cross_session_replay_rejected,
    test_intruder_same_session_replay_exposes_stateless_acceptance.

?- test_agreement_intruder_replay_all.
