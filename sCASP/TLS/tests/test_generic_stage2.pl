test_s1_stage_clienthello_mitm :-
    s1_client_start(
        client_run_generic_mitm, cr_mitm, client_x_mitm,
        ClientHello, ClientState
    ),
    ClientHelloSent =
        s1_packet(client, server, ClientHello, sent),
    s1_intercept(ClientHelloSent, ClientHelloIntercepted),
    s1_intruder_substitute_client_share(
        ClientHello, mallory_to_server_x, ModifiedClientHello
    ),
    s1_mitm_replace_packet(
        ClientHelloIntercepted,
        ModifiedClientHello,
        ClientHelloDelivered
    ),
    s1_delivered_to(
        ClientHelloDelivered, server, ServerReceivedHello
    ).

?- test_s1_stage_clienthello_mitm.
