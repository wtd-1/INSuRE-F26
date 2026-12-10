% Packet-level active MITM extension for the bounded S1 model.
% Load after tls13_agreement_cpsa_s1_dh_mitm.pl.

% Replace an intercepted packet payload and deliver the replacement.
% Sender/receiver remain fixed; only payload is attacker-controlled.
s1_mitm_replace_packet(
    s1_packet(Sender, Receiver, _OldPayload, intercepted),
    NewPayload,
    s1_packet(Sender, Receiver, NewPayload, delivered)
).

% Symbolic decrypt/re-encrypt step. The caller must establish that Mallory
% knows the DH secret for the relevant leg. The session-key predicates
% derive the corresponding handshake traffic keys from that secret.
s1_mitm_reencrypt_server_flight(
    CR, SR, ServerSecret, ClientSecret,
    enc(PlainServerFlight, ServerHandshakeKey),
    enc(PlainServerFlight, ClientHandshakeKey)
) :-
    intruder_knows(ServerSecret),
    intruder_knows(ClientSecret),
    s1_session_keys_from_secret(
        CR, SR, ServerSecret, keys(_, ServerHandshakeKey, _, _)
    ),
    s1_session_keys_from_secret(
        CR, SR, ClientSecret, keys(_, ClientHandshakeKey, _, _)
    ).

% Explicit two-leg packet trace:
% 1. ClientHello is sent, intercepted, modified, and delivered to server.
% 2. Server creates a flight for Mallory's substituted client share.
% 3. Server flight is sent and intercepted.
% 4. Mallory substitutes its ServerHello share, decrypts/re-encrypts the
%    flight using the two leg secrets, and delivers the modified packet.
% 5. The real client rejects the packet during authenticated processing.
s1_active_mitm_packet_trace(
    ClientState,
    ClientHelloSent,
    ClientHelloIntercepted,
    ClientHelloDelivered,
    ServerPacketSent,
    ServerPacketIntercepted,
    ClientPacketDelivered,
    ServerSecret,
    ClientSecret
) :-
    s1_intercept(ClientHelloSent, ClientHelloIntercepted),
    ClientHelloSent = s1_packet(client, server, OriginalClientHello, sent),
    s1_intruder_substitute_client_share(
        OriginalClientHello, mallory_to_server_x, ModifiedClientHello
    ),
    s1_mitm_replace_packet(
        ClientHelloIntercepted, ModifiedClientHello, ClientHelloDelivered
    ),
    s1_delivered_to(ClientHelloDelivered, server, ServerReceivedHello),
    s1_server_start(
        server_run_packet_mitm, ServerReceivedHello,
        sr_mitm, server_y_mitm, server, server_pk, ca,
        ServerHello, ServerCiphertext, _, _
    ),
    ServerPacketSent = s1_packet(
        server, client, cat(ServerHello, ServerCiphertext), sent
    ),
    s1_intercept(ServerPacketSent, ServerPacketIntercepted),
    s1_intruder_substitute_server_share(
        ServerHello, mallory_to_client_y, ClientFacingServerHello
    ),
    ServerSecret = dh_secret(mallory_to_server_x, server_y_mitm),
    ClientSecret = dh_secret(client_x_mitm, mallory_to_client_y),
    s1_mitm_reencrypt_server_flight(
        cr_mitm, sr_mitm, ServerSecret, ClientSecret,
        ServerCiphertext, ClientFacingCiphertext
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
        client_run_mitm_packet, cr_mitm, client_x_mitm,
        exp(gen, client_x_mitm)
    ).
