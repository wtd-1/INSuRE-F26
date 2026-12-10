% Packet-aware TLS 1.3 CPSA S1 application-data extension.
%
% Load after:
%   tls13_terms.pl
%   tls13_intruder.pl
%   tls13_agreement_cpsa_s1_dh_mitm.pl
%   tls13_agreement_cpsa_s1_dh_mitm_appdata.pl
%
% Uses the base model's s1_packet/4, s1_intercept/2, s1_forward/2,
% and s1_delivered_to/3 predicates. Application payloads remain symbolic.

% --------------------------------------------------
% 1. Client emits separate ClientFinished and request packets
% --------------------------------------------------

s1_client_send_request_packets(
    ClientState,
    ServerHello,
    EncryptedServerFlight,
    Server,
    ServerPK,
    CA,
    Request,
    ClientFinishedPacket,
    RequestPacket,
    ClientRequestEvent
) :-
    s1_client_send_request(
        ClientState,
        ServerHello,
        EncryptedServerFlight,
        Server,
        ServerPK,
        CA,
        Request,
        EncryptedClientFinished,
        EncryptedRequest,
        ClientRequestEvent
    ),

    ClientFinishedPacket =
        s1_packet(client, server, EncryptedClientFinished, sent),

    RequestPacket =
        s1_packet(client, server, EncryptedRequest, sent).

% --------------------------------------------------
% 2. Server accepts only delivered ClientFinished/request packets
% --------------------------------------------------

s1_server_receive_request_packet(
    ServerState,
    DeliveredClientFinishedPacket,
    DeliveredRequestPacket,
    Request,
    ServerRequestEvent
) :-
    s1_delivered_to(
        DeliveredClientFinishedPacket,
        server,
        EncryptedClientFinished
    ),

    s1_delivered_to(
        DeliveredRequestPacket,
        server,
        EncryptedRequest
    ),

    s1_server_receive_request(
        ServerState,
        EncryptedClientFinished,
        EncryptedRequest,
        Request,
        ServerRequestEvent
    ).

% --------------------------------------------------
% 3. Server response is permitted only after request receipt
% --------------------------------------------------

s1_server_send_response_packet(
    ServerState,
    DeliveredClientFinishedPacket,
    DeliveredRequestPacket,
    Request,
    ServerRequestEvent,
    Response,
    ResponsePacket
) :-
    s1_delivered_to(
        DeliveredClientFinishedPacket,
        server,
        EncryptedClientFinished
    ),

    s1_delivered_to(
        DeliveredRequestPacket,
        server,
        EncryptedRequest
    ),

    s1_server_send_response_after_request(
        ServerState,
        EncryptedClientFinished,
        EncryptedRequest,
        Request,
        ServerRequestEvent,
        Response,
        EncryptedResponse
    ),

    ResponsePacket =
        s1_packet(
            server, client,
            EncryptedResponse,
            sent
        ).

% --------------------------------------------------
% 4. Client receives a response only from a delivered packet
% --------------------------------------------------

s1_client_receive_response_packet(
    ClientState,
    ServerHello,
    EncryptedServerFlight,
    Server,
    ServerPK,
    CA,
    DeliveredResponsePacket,
    Response,
    ClientFinalEvent
) :-
    s1_delivered_to(
        DeliveredResponsePacket,
        client,
        EncryptedResponse
    ),

    s1_client_receive_response(
        ClientState,
        ServerHello,
        EncryptedServerFlight,
        Server,
        ServerPK,
        CA,
        EncryptedResponse,
        Response,
        ClientFinalEvent
    ).
