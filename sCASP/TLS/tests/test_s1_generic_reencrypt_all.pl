% Focused test for generic packet-level decrypt/re-encrypt MITM.
% Load the packet fixture file with its final query directive removed.

% Mallory can decrypt the server flight with the server-leg secret and
% construct a new ciphertext under the independently derived client-leg key.
test_s1_generic_intruder_reencrypts_server_flight_for_client :-
    s1_client_start(
        client_run_generic_reencrypt, cr_mitm, client_x_mitm,
        ClientHello, ClientState
    ),
    ClientHelloSent = s1_packet(client, server, ClientHello, sent),
    s1_active_mitm_packet_trace_generic_reencrypt(
        ClientState,
        ClientHelloSent,
        ClientHelloIntercepted,
        ClientHelloDelivered,
        ServerPacketSent,
        ServerPacketIntercepted,
        ClientPacketDelivered,
        ServerSecret,
        ClientSecret,
        ServerFlight,
        ClientFacingCiphertext
    ),
    ClientHelloIntercepted = s1_packet(
        client, server, ClientHello, intercepted
    ),
    ClientHelloDelivered = s1_packet(
        client, server,
        cat(cr_mitm, exp(gen, mallory_to_server_x)), delivered
    ),
    ServerPacketSent = s1_packet(server, client, _ServerPayload, sent),
    ServerPacketIntercepted =
        s1_packet(server, client, _ServerPayload, intercepted),
    ClientPacketDelivered = s1_packet(
        server, client, _ClientPayload, delivered
    ),
    ServerSecret = dh_secret(mallory_to_server_x, server_y_mitm),
    ClientSecret = dh_secret(client_x_mitm, mallory_to_client_y),
    intruder_knows(ServerSecret),
    intruder_knows(ClientSecret),
    ServerFlight = server_flight(
        cert_token_server_ca, sig_token_mitm, _ServerFinished
    ),
    ClientFacingCiphertext = enc(
        ServerFlight,
        hash(ClientSecret, 's hs traffic', cr_mitm, sr_mitm)
    ),
    s1_delivered_to(
        ClientPacketDelivered, client,
        cat(ClientFacingServerHello, DeliveredCiphertext)
    ),
    ClientFacingServerHello =
        cat(sr_mitm, exp(gen, mallory_to_client_y)),
    DeliveredCiphertext = ClientFacingCiphertext,
    % The ciphertext is under the client's derived server-handshake key.
    % Rejection therefore tests authenticated transcript binding, not a
    % simple mismatch between ciphertext encryption and decryption keys.
    not s1_client_accepts_flight(
        ClientState,
        ClientFacingServerHello,
        ClientFacingCiphertext,
        server, server_pk, ca
    ).

?- test_tls13_cpsa_s1_generic_intruder_all, test_s1_generic_intruder_reencrypts_server_flight_for_client.

