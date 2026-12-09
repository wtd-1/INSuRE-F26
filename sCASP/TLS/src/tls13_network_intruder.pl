% ==========================================================
% TLS 1.3 agreement model: explicit network relay intruder
%
% Load after:
%   src/tls13_terms.pl
%   src/tls13_roles.pl
%   src/tls13_agreement.pl
%   src/tls13_agreement_state.pl
%
% Scope:
% - Mallory can intercept packets sent between client/server.
% - Mallory can forward the exact packet to its intended
%   recipient, or drop it.
% - Forwarding preserves sender, recipient, run ID, and payload.
% - No message construction, modification, decryption, key
%   derivation, or arbitrary recipient redirection is modeled.
% - This is a pure relational packet-state abstraction, not a
%   concrete network implementation or full Dolev-Yao model.
% ==========================================================

% ----------------------------------------------------------
% 1. Honest role packet constructors
% ----------------------------------------------------------

% Client sends ClientHello to the server.
agreement_client_hello_packet(
    client_hello_message(RunID, ClientHello),
    network_packet(
        client, server, RunID,
        client_hello_message(RunID, ClientHello),
        sent
    )
).

% Server sends ServerHello and its encrypted handshake flight.
% These are carried together in one modeled packet payload for
% this bounded relay test; the TLS messages remain distinct terms.
agreement_server_flight_packet(
    RunID, ServerHello, EncryptedServerFlight,
    network_packet(
        server, client, RunID,
        server_flight(ServerHello, EncryptedServerFlight),
        sent
    )
).

% Client sends its encrypted ClientFinished to the server.
agreement_client_finished_packet(
    ClientState,
    network_packet(
        client, server, RunID,
        client_finished(EncryptedClientFinished),
        sent
    )
) :-
    agreement_client_completion(
        ClientState, _ClientEvent, EncryptedClientFinished
    ),
    ClientState =
        client_state(RunID, _CR, _SR, _CX, _SY,
                     _Server, _ServerPK, _CA,
                     _Transcript, _ServerFinished,
                     EncryptedClientFinished).

% ----------------------------------------------------------
% 2. Mallory's network control
% ----------------------------------------------------------

% Intercept any sent packet. All packet fields are preserved.
agreement_intruder_intercepts(
    network_packet(Sender, Receiver, RunID, Payload, sent),
    network_packet(Sender, Receiver, RunID, Payload,
                   intercepted_by_mallory)
).

% Forward an intercepted packet unchanged to its intended
% recipient. No transition exists from sent directly to delivered.
agreement_intruder_forwards(
    network_packet(Sender, Receiver, RunID, Payload,
                   intercepted_by_mallory),
    network_packet(Sender, Receiver, RunID, Payload, delivered)
).

% Mallory may withhold a packet instead of forwarding it.
agreement_intruder_drops(
    network_packet(Sender, Receiver, RunID, Payload,
                   intercepted_by_mallory),
    network_packet(Sender, Receiver, RunID, Payload, dropped)
).

% A recipient can consume only a packet explicitly marked delivered
% and addressed to that recipient for the expected run.
agreement_network_delivered_to(
    network_packet(_Sender, Receiver, RunID, Payload, delivered),
    Receiver, RunID, Payload
).
