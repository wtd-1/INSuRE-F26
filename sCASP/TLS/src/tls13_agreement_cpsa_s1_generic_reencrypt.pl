% Additive generic re-encryption step for the bounded S1 packet MITM model.
% Load after tls13_agreement_cpsa_s1_generic_intruder.pl.
%
% This composes the already-tested packet decryption operation with a
% symmetric enc/2 constructor. It deliberately does not add encryption
% construction to the recursive knows/2 relation.

% Mallory decrypts the intercepted server flight using the server-leg
% handshake key, then encrypts that recovered plaintext under the
% independently derived client-leg server-handshake key.
intruder_reencrypts_intercepted_server_flight(
    InterceptedServerPacket,
    CR, SR,
    ServerSecret, ClientSecret,
    ServerFlight,
    ClientFacingCiphertext
) :-
    intruder_decrypts_intercepted_server_flight(
        InterceptedServerPacket,
        CR, SR, ServerSecret, ServerFlight
    ),
    intruder_knows(ClientSecret),
    server_handshake_key(
        CR, SR, ClientSecret, ClientFacingServerHandshakeKey
    ),
    ClientFacingCiphertext =
        enc(ServerFlight, ClientFacingServerHandshakeKey).

% Full two-leg packet trace using the generic decrypt/re-encrypt operation.
% The real client rejects because CertificateVerify is authorized for the
% server's received ClientHello share, not the client's original share and
% the substituted ServerHello share.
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
) :-
    s1_intercept(ClientHelloSent, ClientHelloIntercepted),
    ClientHelloSent =
        s1_packet(client, server, OriginalClientHello, sent),
    s1_intruder_substitute_client_share(
        OriginalClientHello, mallory_to_server_x, ModifiedClientHello
    ),
    s1_mitm_replace_packet(
        ClientHelloIntercepted, ModifiedClientHello, ClientHelloDelivered
    ),
    s1_delivered_to(
        ClientHelloDelivered, server, ServerReceivedHello
    ),
    s1_server_start(
        server_run_generic_reencrypt, ServerReceivedHello,
        sr_mitm, server_y_mitm, server, server_pk, ca,
        ServerHello, ServerCiphertext, _ServerState, _ServerEvent
    ),
    ServerPacketSent = s1_packet(
        server, client, cat(ServerHello, ServerCiphertext), sent
    ),
    s1_intercept(ServerPacketSent, ServerPacketIntercepted),
    ServerSecret = dh_secret(mallory_to_server_x, server_y_mitm),
    ClientSecret = dh_secret(client_x_mitm, mallory_to_client_y),
    intruder_reencrypts_intercepted_server_flight(
        ServerPacketIntercepted,
        cr_mitm, sr_mitm,
        ServerSecret, ClientSecret,
        ServerFlight, ClientFacingCiphertext
    ),
    s1_intruder_substitute_server_share(
        ServerHello, mallory_to_client_y, ClientFacingServerHello
    ),
    s1_mitm_replace_packet(
        ServerPacketIntercepted,
        cat(ClientFacingServerHello, ClientFacingCiphertext),
        ClientPacketDelivered
    ),
    s1_delivered_to(
        ClientPacketDelivered, client,
        cat(DeliveredServerHello, DeliveredCiphertext)
    ),
    DeliveredServerHello = ClientFacingServerHello,
    DeliveredCiphertext = ClientFacingCiphertext,
    ClientState = s1_client_state(
        client_run_generic_reencrypt, cr_mitm, client_x_mitm,
        exp(gen, client_x_mitm)
    ).
