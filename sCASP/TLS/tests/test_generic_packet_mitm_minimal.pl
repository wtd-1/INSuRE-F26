test_s1_generic_packet_mitm_trace_generated :-
    s1_client_start(
        client_run_generic_mitm, cr_mitm, client_x_mitm,
        ClientHello, ClientState
    ),
    ClientHelloSent =
        s1_packet(client, server, ClientHello, sent),
    s1_active_mitm_packet_trace_generic(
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
    ClientHelloIntercepted =
        s1_packet(client, server, _, intercepted),
    ClientHelloDelivered =
        s1_packet(client, server, _, delivered),
    ServerPacketIntercepted =
        s1_packet(server, client, _, intercepted),
    ClientPacketDelivered =
        s1_packet(server, client, _, delivered),
    ServerSecret = dh_secret(mallory_to_server_x, server_y_mitm),
    ClientSecret = dh_secret(client_x_mitm, mallory_to_client_y),
    ServerFlight = server_flight(_, _, _),
    ClientFacingCiphertext = enc(_, _).

?- test_s1_generic_packet_mitm_trace_generated.
