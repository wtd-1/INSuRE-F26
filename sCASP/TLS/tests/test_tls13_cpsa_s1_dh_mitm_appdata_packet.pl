% Tests for the packet-aware TLS 1.3 CPSA S1 app-data extension.
%
% Load:
%   tls13_terms.pl
%   tls13_intruder.pl
%   tls13_agreement_cpsa_s1_dh_mitm.pl
%   tls13_agreement_cpsa_s1_dh_mitm_appdata.pl
%   tls13_agreement_cpsa_s1_dh_mitm_appdata_packet.pl
%   this file

% Sentinel fact keeps network_message/1 defined when the intruder model is loaded.
network_message(no_global_payloads_in_this_test).

s1_trusted_ca(ca).

s1_ca_issued_certificate(
    ca, server, server_pk, cert_token_packet_app
).

s1_authorized_signature(
    server, server_pk,
    cr_packet_app, sr_packet_app,
    exp(gen, client_x_packet_app),
    exp(gen, server_y_packet_app),
    cert_token_packet_app,
    sig_token_packet_app
).

% --------------------------------------------------
% 1. Honest packet delivery in both directions
% --------------------------------------------------

test_s1_appdata_packet_honest_exchange :-
    s1_client_start(
        client_packet_app_run,
        cr_packet_app,
        client_x_packet_app,
        ClientHello,
        ClientState
    ),

    s1_intercept(
        s1_packet(client, server, ClientHello, sent),
        InterceptedClientHello
    ),
    s1_forward(InterceptedClientHello, DeliveredClientHello),
    s1_delivered_to(DeliveredClientHello, server, ReceivedClientHello),

    s1_server_start(
        server_packet_app_run,
        ReceivedClientHello,
        sr_packet_app,
        server_y_packet_app,
        server,
        server_pk,
        ca,
        ServerHello,
        EncryptedServerFlight,
        ServerState,
        _ServerEvent
    ),

    s1_intercept(
        s1_packet(
            server, client,
            cat(ServerHello, EncryptedServerFlight),
            sent
        ),
        InterceptedServerFlight
    ),
    s1_forward(InterceptedServerFlight, DeliveredServerFlight),
    s1_delivered_to(
        DeliveredServerFlight,
        client,
        cat(ReceivedServerHello, ReceivedEncryptedServerFlight)
    ),

    s1_client_send_request_packets(
        ClientState,
        ReceivedServerHello,
        ReceivedEncryptedServerFlight,
        server,
        server_pk,
        ca,
        packet_application_request,
        ClientFinishedPacket,
        RequestPacket,
        _ClientRequestEvent
    ),

    s1_intercept(ClientFinishedPacket, InterceptedClientFinished),
    s1_forward(InterceptedClientFinished, DeliveredClientFinished),

    s1_intercept(RequestPacket, InterceptedRequest),
    s1_forward(InterceptedRequest, DeliveredRequest),

    s1_server_receive_request_packet(
        ServerState,
        DeliveredClientFinished,
        DeliveredRequest,
        packet_application_request,
        ServerRequestEvent
    ),

    s1_server_send_response_packet(
        ServerState,
        DeliveredClientFinished,
        DeliveredRequest,
        packet_application_request,
        ServerRequestEvent,
        packet_application_response,
        ResponsePacket
    ),

    s1_intercept(ResponsePacket, InterceptedResponse),
    s1_forward(InterceptedResponse, DeliveredResponse),

    s1_client_receive_response_packet(
        ClientState,
        ReceivedServerHello,
        ReceivedEncryptedServerFlight,
        server,
        server_pk,
        ca,
        DeliveredResponse,
        packet_application_response,
        ClientFinalEvent
    ),

    s1_appdata_correspondence(
        ClientFinalEvent,
        ServerRequestEvent
    ).

% --------------------------------------------------
% 2. An intercepted packet is not a delivered packet
% --------------------------------------------------

test_s1_appdata_packet_rejects_intercepted_request :-
    s1_client_start(
        client_intercepted_run,
        cr_packet_app,
        client_x_packet_app,
        ClientHello,
        ClientState
    ),

    s1_server_start(
        server_intercepted_run,
        ClientHello,
        sr_packet_app,
        server_y_packet_app,
        server,
        server_pk,
        ca,
        ServerHello,
        EncryptedServerFlight,
        ServerState,
        _ServerEvent
    ),

    s1_client_send_request_packets(
        ClientState,
        ServerHello,
        EncryptedServerFlight,
        server,
        server_pk,
        ca,
        packet_application_request,
        ClientFinishedPacket,
        RequestPacket,
        _ClientRequestEvent
    ),

    s1_intercept(ClientFinishedPacket, InterceptedClientFinished),
    s1_intercept(RequestPacket, InterceptedRequest),

    not s1_server_receive_request_packet(
        ServerState,
        InterceptedClientFinished,
        InterceptedRequest,
        packet_application_request,
        _ServerRequestEvent
    ).

test_tls13_cpsa_s1_dh_mitm_appdata_packet_all :-
    test_s1_appdata_packet_honest_exchange,
    test_s1_appdata_packet_rejects_intercepted_request.

?- test_tls13_cpsa_s1_dh_mitm_appdata_packet_all.
