% ==========================================================
% Cross-session ClientFinished replay test
%
% Load these files before this test:
%   src/tls13_terms.pl
%   src/tls13_roles.pl
%   src/tls13_agreement.pl
%
% This test creates two independent honest sessions, confirms
% that each session accepts its own ClientFinished, and checks
% that neither session accepts the other session's message.
%
% Scope limitation:
%   This is direct cross-session message substitution. It does
%   not yet model an intruder's knowledge, interception, replay
%   scheduling, or arbitrary interleavings. It is not an
%   injective-agreement proof.
% ==========================================================

agreement_trusted_ca(ca).
agreement_server_key_pair(server_pk, server_sk).

% Both sessions complete honestly, but a Finished message from
% one session must not complete the other session.
test_agreement_rejects_cross_session_client_finished_replay :-
    % Establish Session A.
    agreement_honest_session(
        run_a,
        cr_a, sr_a, client_x_a, server_y_a,
        server, server_pk, server_sk, ca,
        ClientStateA, ServerStateA
    ),

    % Establish Session B with distinct session parameters.
    agreement_honest_session(
        run_b,
        cr_b, sr_b, client_x_b, server_y_b,
        server, server_pk, server_sk, ca,
        ClientStateB, ServerStateB
    ),

    % Extract each session's completed client event and message.
    agreement_client_completion(
        ClientStateA, ClientEventA, ClientFinishedA
    ),
    agreement_client_completion(
        ClientStateB, ClientEventB, ClientFinishedB
    ),

    % Confirm each server accepts its own session's Finished.
    agreement_server_accept_client_finished(
        ServerStateA, ClientFinishedA, ServerEventA
    ),
    agreement_server_accept_client_finished(
        ServerStateB, ClientFinishedB, ServerEventB
    ),

    % Confirm the corresponding role parameters match within
    % each honest session.
    ClientEventA =
        client_completed(
            run_a, cr_a, sr_a, client_x_a, server_y_a,
            server, server_pk, ca
        ),
    ServerEventA =
        server_completed(
            run_a, cr_a, sr_a, client_x_a, server_y_a,
            server, server_pk, ca
        ),
    ClientEventB =
        client_completed(
            run_b, cr_b, sr_b, client_x_b, server_y_b,
            server, server_pk, ca
        ),
    ServerEventB =
        server_completed(
            run_b, cr_b, sr_b, client_x_b, server_y_b,
            server, server_pk, ca
        ),

    % Cross-session substitution must fail in both directions.
    not agreement_server_accept_client_finished(
        ServerStateA,
        ClientFinishedB,
        server_completed(
            run_a, cr_a, sr_a, client_x_a, server_y_a,
            server, server_pk, ca
        )
    ),
    not agreement_server_accept_client_finished(
        ServerStateB,
        ClientFinishedA,
        server_completed(
            run_b, cr_b, sr_b, client_x_b, server_y_b,
            server, server_pk, ca
        )
    ).

?- test_agreement_rejects_cross_session_client_finished_replay.
