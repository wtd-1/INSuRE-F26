% Isolated network tampering test. Load the same model files as the aggregate test.

agreement_trusted_ca(ca).
agreement_server_key_pair(server_pk, server_sk).

test_intruder_replaces_server_ciphertext_rejected :-
    agreement_client_hello(run_tamper_cipher, cr_tamper_cipher, client_x_tamper_cipher, ClientHello),
    agreement_server_create_flight(
        run_tamper_cipher, ClientHello,
        sr_tamper_cipher, server_y_tamper_cipher,
        server, server_pk, server_sk, ca,
        ServerHello, EncryptedServerFlight, _ServerState
    ),
    agreement_server_flight_packet(
        run_tamper_cipher, ServerHello, EncryptedServerFlight, ServerFlightSent
    ),
    agreement_intruder_intercepts(ServerFlightSent, ServerFlightIntercepted),
    agreement_intruder_replaces_server_flight_ciphertext(
        ServerFlightIntercepted, ModifiedServerFlight
    ),
    agreement_intruder_forwards_modified(ModifiedServerFlight, DeliveredServerFlight),
    agreement_network_delivered_to(
        DeliveredServerFlight, client, run_tamper_cipher,
        server_flight(ReceivedServerHello, ReplacedCiphertext)
    ),
    not agreement_client_process_server_flight(
        ClientHello, ReceivedServerHello, ReplacedCiphertext,
        server, server_pk, ca, _ClientState
    ).

?- test_intruder_replaces_server_ciphertext_rejected.
