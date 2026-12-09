% Isolated network tampering test. Load the same model files as the aggregate test.

agreement_trusted_ca(ca).
agreement_server_key_pair(server_pk, server_sk).

test_intruder_modifies_client_hello_random_rejected :-
    agreement_client_hello(run_tamper_hello, original_cr, client_x_tamper, OriginalClientHello),
    agreement_client_hello_packet(OriginalClientHello, SentPacket),
    agreement_intruder_intercepts(SentPacket, InterceptedPacket),
    agreement_intruder_modifies_client_hello_random(InterceptedPacket, mallory_cr, ModifiedPacket),
    agreement_intruder_forwards_modified(ModifiedPacket, DeliveredModifiedPacket),
    agreement_network_delivered_to(DeliveredModifiedPacket, server, run_tamper_hello, ModifiedClientHello),
    agreement_server_create_flight(
        run_tamper_hello, ModifiedClientHello,
        sr_tamper, server_y_tamper,
        server, server_pk, server_sk, ca,
        ServerHello, EncryptedServerFlight, _ServerState
    ),
    not agreement_client_process_server_flight(
        OriginalClientHello, ServerHello, EncryptedServerFlight,
        server, server_pk, ca, _ClientState
    ).

?- test_intruder_modifies_client_hello_random_rejected.
