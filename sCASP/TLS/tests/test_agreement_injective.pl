% Test: bounded two-run injective agreement.
% Load tls13_terms.pl, tls13_roles.pl, tls13_agreement.pl,
% and tls13_agreement_injective.pl first.

agreement_trusted_ca(ca).
agreement_server_key_pair(server_pk, server_sk).

test_agreement_injective_two_runs :-
    agreement_honest_session(
        run_injective_1,
        cr_injective_1,
        sr_injective_1,
        client_x_injective_1,
        server_y_injective_1,
        server,
        server_pk,
        server_sk,
        ca,
        ClientState1,
        ServerState1
    ),

    agreement_honest_session(
        run_injective_2,
        cr_injective_2,
        sr_injective_2,
        client_x_injective_2,
        server_y_injective_2,
        server,
        server_pk,
        server_sk,
        ca,
        ClientState2,
        ServerState2
    ),

    agreement_injective_pair(
        ClientState1, ServerState1,
        ClientState2, ServerState2
    ).

test_agreement_injective_all :-
    test_agreement_injective_two_runs.

?- test_agreement_injective_all.
