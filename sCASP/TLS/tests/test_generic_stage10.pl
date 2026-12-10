% Stage 10: Complete packet-level MITM and client rejection.
%
% Mallory replaces both DH shares, derives the two independent
% handshake secrets, decrypts the server flight, and re-encrypts
% it for the client. The client must reject the server signature
% because it is bound to the server-leg DH shares.

test_s1_stage_client_rejects_generic_mitm :-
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

    % Server generates its response using Mallory's substituted share.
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

    % Derive the two independent DH secrets.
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

    % Derive both server-handshake traffic keys.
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

    % Recover the server flight using the server-leg key.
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

    % Re-encrypt the recovered flight using the client-leg key.
    intruder_constructs_from_packets(
        ClientHelloIntercepted,
        ServerPacketIntercepted,
        ServerFlight,
        ClientTrafficKey,
        ClientFacingCiphertext
    ),

    ClientFacingCiphertext =
        enc(ServerFlight, ClientTrafficKey),

    % Replace the server's DH share for the client.
    s1_intruder_substitute_server_share(
        ServerHello,
        mallory_to_client_y,
        ClientFacingServerHello
    ),

    ClientFacingServerHello =
        cat(sr_mitm, exp(gen, mallory_to_client_y)),

    % The server signature is not authorized for the client's
    % original client share and the substituted server share.
    not(
        s1_verify_server_transcript(
            cr_mitm,
            sr_mitm,
            exp(gen, client_x_mitm),
            exp(gen, mallory_to_client_y),
            server,
            server_pk,
            cert_token_server_ca,
            sig_token_mitm
        )
    ),

    % The client must reject the complete flight.
    not(
        s1_client_accepts_flight(
            ClientState,
            ClientFacingServerHello,
            ClientFacingCiphertext,
            server,
            server_pk,
            ca
        )
    ).

?- test_s1_stage_client_rejects_generic_mitm.