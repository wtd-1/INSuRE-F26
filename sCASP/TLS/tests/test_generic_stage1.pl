test_s1_stage_client_start :-
    s1_client_start(
        client_run_generic_mitm, cr_mitm, client_x_mitm,
        ClientHello, ClientState
    ).

?- test_s1_stage_client_start.
