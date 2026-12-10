
test_s1_stage_intruder_reencrypts_server_flight :-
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

    % Derive both independent DH secrets.
    ServerSecret =
        dh_secret(mallory_to_server_x, server_y_mitm),
    ClientSecret =
        dh_secret(client_x_mitm, mallory_to_client_y),

    intruder_knows_from_packets(
        ClientHelloIntercepted, ServerPacketIntercepted, ServerSecret
    ),
    intruder_knows_from_packets(
        ClientHelloIntercepted, ServerPacketIntercepted, ClientSecret
    ),

    % Derive both traffic keys.
    ServerTrafficKey =
        hash(ServerSecret, 's hs traffic', cr_mitm, sr_mitm),
    ClientTrafficKey =
        hash(ClientSecret, 's hs traffic', cr_mitm, sr_mitm),

    intruder_knows_from_packets(
        ClientHelloIntercepted, ServerPacketIntercepted, ServerTrafficKey
    ),
    intruder_knows_from_packets(
        ClientHelloIntercepted, ServerPacketIntercepted, ClientTrafficKey
    ),

    % Recover the server flight using the server-leg key.
    ServerPacketIntercepted =
        s1_packet(
            server, client,
            cat(
                cat(sr_mitm, exp(gen, server_y_mitm)),
                enc(ServerFlight, ServerTrafficKey)
            ),
            intercepted
        ),
    ServerFlight = server_flight(_, _, _),

    % Construct replacement ciphertext using the client-leg key.
    intruder_constructs_from_packets(
        ClientHelloIntercepted, ServerPacketIntercepted,
        ServerFlight, ClientTrafficKey, ClientFacingCiphertext
    ),

    ClientFacingCiphertext = enc(ServerFlight, ClientTrafficKey).

?- test_s1_stage_intruder_reencrypts_server_flight.
