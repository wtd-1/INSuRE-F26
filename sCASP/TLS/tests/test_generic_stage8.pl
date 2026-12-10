
test_s1_stage_intruder_decrypts_server_flight :-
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

    % Mallory derives the server-leg DH secret from observed packets.
    ServerSecret =
        dh_secret(mallory_to_server_x, server_y_mitm),
    intruder_knows_from_packets(
        ClientHelloIntercepted, ServerPacketIntercepted, ServerSecret
    ),

    % Mallory derives the server handshake traffic key.
    ServerTrafficKey =
        hash(ServerSecret, 's hs traffic', cr_mitm, sr_mitm),
    intruder_knows_from_packets(
        ClientHelloIntercepted, ServerPacketIntercepted, ServerTrafficKey
    ),

    % Decryption: match the intercepted ciphertext against the
    % derived key and recover its plaintext structurally.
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

?- test_s1_stage_intruder_decrypts_server_flight.
