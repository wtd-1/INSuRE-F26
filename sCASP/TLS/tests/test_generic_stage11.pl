
% Stage 11: Complete packet-level MITM trace.
% The modified server packet is delivered to the client,
% which rejects the server authentication.

test_s1_stage_delivered_mitm_packet_rejected :-
    s1_client_start(
        client_run_generic_mitm,
        cr_mitm,
        client_x_mitm,
        ClientHello,
        ClientState
    ),

    % Intercept and replace the client's DH share.
    ClientHelloSent =
        s1_packet(client, server, ClientHello, sent),
    s1_intercept(ClientHelloSent, ClientHelloIntercepted),

    s1_intruder_substitute_client_share(
        ClientHello,
        mallory_to_server_x,
        ModifiedClientHello
    ),

    s1_mitm_replace_packet(
        ClientHelloIntercepted,
        ModifiedClientHello,
        ClientHelloDelivered
    ),

    s1_delivered_to(
        ClientHelloDelivered,
        server,
        ServerReceivedHello
    ),

    % Server generates its response.
    s1_server_start(
        server_run_generic_mitm,
        ServerReceivedHello,
        sr_mitm,
        server_y_mitm,
        server,
        server_pk,
        ca,
        ServerHello,
        ServerCiphertext,
        _,
        _
    ),

    ServerPacketSent =
        s1_packet(
            server,
            client,
            cat(ServerHello, ServerCiphertext),
            sent
        ),

    s1_intercept(
        ServerPacketSent,
        ServerPacketIntercepted
    ),

    % Derive both independent DH secrets.
    ServerSecret =
        dh_secret(mallory_to_server_x, server_y_mitm),
    ClientSecret =
        dh_secret(client_x_mitm, mallory_to_client_y),

    intruder_knows_from_packets(
        ClientHelloIntercepted,
        ServerPacketIntercepted,
        ServerSecret
    ),

    intruder_knows_from_packets(
        ClientHelloIntercepted,
        ServerPacketIntercepted,
        ClientSecret
    ),

    % Derive both handshake traffic keys.
    ServerTrafficKey =
        hash(ServerSecret, 's hs traffic', cr_mitm, sr_mitm),
    ClientTrafficKey =
        hash(ClientSecret, 's hs traffic', cr_mitm, sr_mitm),

    intruder_knows_from_packets(
        ClientHelloIntercepted,
        ServerPacketIntercepted,
        ServerTrafficKey
    ),

    intruder_knows_from_packets(
        ClientHelloIntercepted,
        ServerPacketIntercepted,
        ClientTrafficKey
    ),

    % Recover the server flight.
    ServerPacketIntercepted =
        s1_packet(
            server,
            client,
            cat(
                cat(sr_mitm, exp(gen, server_y_mitm)),
                enc(ServerFlight, ServerTrafficKey)
            ),
            intercepted
        ),

    ServerFlight = server_flight(_, _, _),

    % Re-encrypt it for the client.
    intruder_constructs_from_packets(
        ClientHelloIntercepted,
        ServerPacketIntercepted,
        ServerFlight,
        ClientTrafficKey,
        ClientFacingCiphertext
    ),

    ClientFacingCiphertext =
        enc(ServerFlight, ClientTrafficKey),

    % Replace the server's DH share.
    s1_intruder_substitute_server_share(
        ServerHello,
        mallory_to_client_y,
        ClientFacingServerHello
    ),

    ClientFacingServerHello =
        cat(sr_mitm, exp(gen, mallory_to_client_y)),

    % Replace the intercepted server packet and deliver it.
    ClientFacingPayload =
        cat(ClientFacingServerHello, ClientFacingCiphertext),

    s1_mitm_replace_packet(
        ServerPacketIntercepted,
        ClientFacingPayload,
        ClientPacketDelivered
    ),

    ClientPacketDelivered =
        s1_packet(server, client, ClientFacingPayload, delivered),

    s1_delivered_to(
        ClientPacketDelivered,
        client,
        ClientReceivedPayload
    ),

    ClientReceivedPayload =
        cat(DeliveredServerHello, DeliveredCiphertext),

    DeliveredServerHello = ClientFacingServerHello,
    DeliveredCiphertext = ClientFacingCiphertext,

    % Client rejects the delivered packet.
    not(
        s1_client_accepts_flight(
            ClientState,
            DeliveredServerHello,
            DeliveredCiphertext,
            server,
            server_pk,
            ca
        )
    ).

?- test_s1_stage_delivered_mitm_packet_rejected.
