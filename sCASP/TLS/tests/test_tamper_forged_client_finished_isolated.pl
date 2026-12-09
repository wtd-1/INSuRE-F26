% Isolated network tampering test. Load the same model files as the aggregate test.

agreement_trusted_ca(ca).
agreement_server_key_pair(server_pk, server_sk).

test_intruder_injects_forged_client_finished_rejected :-
    agreement_client_hello(run_inject_finished, cr_inject, client_x_inject, ClientHello),
    agreement_server_create_flight(
        run_inject_finished, ClientHello,
        sr_inject, server_y_inject,
        server, server_pk, server_sk, ca,
        _ServerHello, _EncryptedServerFlight, ServerState
    ),
    agreement_server_handshake_initial_state(ServerState, WaitingState),
    agreement_intruder_injects_client_finished(
        run_inject_finished,
        enc(forged_client_finished, attacker_key),
        InjectedPacket
    ),
    agreement_network_delivered_to(
        InjectedPacket, server, run_inject_finished,
        client_finished(ReceivedForgedFinished)
    ),
    not agreement_server_handshake_transition(
        WaitingState,
        ReceivedForgedFinished,
        _CompletedState,
        server_completed(
            run_inject_finished, cr_inject, sr_inject,
            client_x_inject, server_y_inject,
            server, server_pk, ca
        )
    ).

?- test_intruder_injects_forged_client_finished_rejected.
