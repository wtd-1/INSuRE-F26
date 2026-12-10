agreement_trusted_ca(ca).
agreement_server_key_pair(server_pk, server_sk).

injective_probe_20261210 :-
    agreement_honest_session(
        probe_run_alpha_20261210,
        probe_cr_alpha, probe_sr_alpha,
        probe_cx_alpha, probe_sy_alpha,
        server, server_pk, server_sk, ca,
        ClientState1, ServerState1
    ),
    agreement_honest_session(
        probe_run_beta_20261210,
        probe_cr_beta, probe_sr_beta,
        probe_cx_beta, probe_sy_beta,
        server, server_pk, server_sk, ca,
        ClientState2, ServerState2
    ),
    agreement_injective_pair(
        ClientState1, ServerState1,
        ClientState2, ServerState2
    ).

?- injective_probe_20261210.