% ==========================================================
% TLS 1.3 agreement model: bounded message tampering/injection
%
% Load after:
%   src/tls13_terms.pl
%   src/tls13_roles.pl
%   src/tls13_agreement.pl
%   src/tls13_agreement_state.pl
%   src/tls13_network_intruder.pl
%
% Scope:
% - Mallory can alter the public ClientHello random field after
%   intercepting a ClientHello.
% - Mallory can replace an encrypted server-flight ciphertext with
%   attacker-chosen junk, without decrypting the original.
% - Mallory can inject an attacker-chosen ClientFinished term.
% - Modified packets must still be forwarded before consumption.
% - No decryption, key derivation, signature forgery, or arbitrary
%   construction from learned subterms is modeled.
% - This is a bounded symbolic attacker extension, not a complete
%   Dolev-Yao intruder or concrete TLS record-layer model.
% ==========================================================

% ----------------------------------------------------------
% 1. Modify the public ClientHello random
% ----------------------------------------------------------

agreement_intruder_modifies_client_hello_random(
    network_packet(
        client, server, RunID,
        client_hello_message(
            RunID, cat(_OriginalClientRandom, exp(gen, ClientExponent))
        ),
        intercepted_by_mallory
    ),
    ModifiedClientRandom,
    network_packet(
        client, server, RunID,
        client_hello_message(
            RunID, cat(ModifiedClientRandom, exp(gen, ClientExponent))
        ),
        modified_by_mallory
    )
).

% Forward a modified packet. Its sender, intended receiver, run ID,
% and modified payload are retained.
agreement_intruder_forwards_modified(
    network_packet(Sender, Receiver, RunID, Payload, modified_by_mallory),
    network_packet(Sender, Receiver, RunID, Payload, delivered)
).

% ----------------------------------------------------------
% 2. Replace an encrypted server-flight ciphertext
% ----------------------------------------------------------

% Mallory does not decrypt the original ciphertext. It replaces the
% entire ciphertext with an unrelated attacker-generated term.
agreement_intruder_replaces_server_flight_ciphertext(
    network_packet(
        server, client, RunID,
        server_flight(ServerHello, _OriginalCiphertext),
        intercepted_by_mallory
    ),
    network_packet(
        server, client, RunID,
        server_flight(
            ServerHello,
            enc(forged_server_flight, attacker_key)
        ),
        modified_by_mallory
    )
).

% ----------------------------------------------------------
% 3. Inject a forged ClientFinished
% ----------------------------------------------------------

% This explicitly models an attacker-created packet addressed to
% the server. The supplied payload is arbitrary attacker-chosen
% data; no claim is made that Mallory knows the session key.
agreement_intruder_injects_client_finished(
    RunID,
    ForgedEncryptedClientFinished,
    network_packet(
        mallory, server, RunID,
        client_finished(ForgedEncryptedClientFinished),
        delivered
    )
).
