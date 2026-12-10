
test_s1_stage_server_flight_decryption :-
    s1_client_start(
        client_run_generic_mitm, cr_mitm, client_x_mitm,
        ClientHello, _
    ),
    ClientHelloSent =
        s1_packet(client, server, ClientHello, sent),
    s1_intercept(ClientHelloSent, ClientHelloIntercepted),
    s1_intruder_substitute_client_share(
        ClientHello, mallory_to_server_x, ModifiedClientHello
    ),
    s1_mitm_replace_packet(
        ClientHelloIntercepted, ModifiedClientHello,
        ClientHelloDelivered
    ),
    s1_delivered_to(
        ClientHelloDelivered, server, ServerReceivedHello
    ),
    s1_server_start(
        server_run_generic_mitm, ServerReceivedHello,
        sr_mitm, server_y_mitm, server, server_pk, ca,
        ServerHello, ServerCiphertext, _, _
    ),
    ServerPacketSent =
        s1_packet(server, client, cat(ServerHello, ServerCiphertext), sent),
    s1_intercept(ServerPacketSent, ServerPacketIntercepted),

    ServerSecret =
        dh_secret(mallory_to_server_x, server_y_mitm),

    % Verify the server's actual handshake key.
    s1_session_keys_from_secret(
        cr_mitm, sr_mitm, ServerSecret,
        keys(_, ServerTrafficKey, _, _)
    ),

    % Match the intercepted packet's ciphertext directly.
    ServerPacketIntercepted =
        s1_packet(
            server, client,
            cat(
                cat(sr_mitm, exp(gen, server_y_mitm)),
                enc(ServerFlight, ServerTrafficKey)
            ),
            intercepted
        ),

    ServerFlight = server_flight(_, _, _).

?- test_s1_stage_server_flight_decryption.
