
% ==================================================
% TLS 1.3 Integrated Security Model
% ==================================================
%
% Bounded symbolic model of an honest TLS 1.3
% client/server handshake with a network intruder.
%
% Requires:
%   tls13_terms.pl
%   tls13_roles.pl
%   tls13_intruder.pl
%
% This model abstracts cryptographic operations.
% It does not implement concrete TLS cryptography.

% --------------------------------------------------
% 1. Fixed honest-session parameters
% --------------------------------------------------

tls13_security_parameters(
    cr,
    sr,
    client_x,
    server_y,
    server,
    server_pk,
    server_sk,
    ca
).

% The server's signing key pair.
server_key_pair(server_pk, server_sk).

% --------------------------------------------------
% 2. Honest session keys
% --------------------------------------------------

tls13_security_keys(
    keys(ClientHandshakeKey,
         ServerHandshakeKey,
         ClientApplicationKey,
         ServerApplicationKey)
) :-
    tls13_session_keys(
        cr,
        sr,
        client_x,
        server_y,
        keys(ClientHandshakeKey,
             ServerHandshakeKey,
             ClientApplicationKey,
             ServerApplicationKey)
    ).

% --------------------------------------------------
% 3. Network messages
% --------------------------------------------------

% Public DH shares are visible to Mallory.
network_message(exp(gen, client_x)).
network_message(exp(gen, server_y)).

% Construct one complete honest TLS 1.3 exchange.
% The application payloads are symbolic placeholders.
tls13_security_exchange(Exchange) :-
    tls13_honest_exchange(
        cr,
        sr,
        client_x,
        server_y,
        server,
        server_pk,
        server_sk,
        ca,
        application_request,
        application_response,
        Exchange
    ).

% All messages below are taken from the same
% constructed honest exchange.

network_message(ClientHello) :-
    tls13_security_exchange(
        exchange(ClientHello, _, _, _, _, _)
    ).

network_message(ServerHello) :-
    tls13_security_exchange(
        exchange(_, ServerHello, _, _, _, _)
    ).

network_message(EncryptedServerFlight) :-
    tls13_security_exchange(
        exchange(_, _, EncryptedServerFlight, _, _, _)
    ).

network_message(EncryptedClientFinished) :-
    tls13_security_exchange(
        exchange(_, _, _, EncryptedClientFinished, _, _)
    ).

network_message(EncryptedRequest) :-
    tls13_security_exchange(
        exchange(_, _, _, _, EncryptedRequest, _)
    ).

network_message(EncryptedResponse) :-
    tls13_security_exchange(
        exchange(_, _, _, _, _, EncryptedResponse)
    ).

% --------------------------------------------------
% 4. Server flight delivery
% --------------------------------------------------

% The client receives the server's encrypted flight.
% The client can decrypt it using its independently
% derived server handshake traffic key.

server_flight_delivered(Certificate, CertificateVerify, Finished) :-
    tls13_security_exchange(
        exchange(
            _,
            _,
            EncryptedServerFlight,
            _,
            _,
            _
        )
    ),

    EncryptedServerFlight =
        enc(
            server_flight(
                Certificate,
                CertificateVerify,
                Finished
            ),
            ServerHandshakeKey
        ),

    tls13_security_keys(
        keys(_, ServerHandshakeKey, _, _)
    ).

% --------------------------------------------------
% 5. Server certificate verification
% --------------------------------------------------

% The certificate must identify the expected server,
% contain the expected public key, and be signed by
% the trusted CA in this symbolic model.

valid_server_certificate(Certificate) :-
    certificate(server, server_pk, ca, Certificate).

% --------------------------------------------------
% 6. CertificateVerify verification
% --------------------------------------------------

% The expected server signing key must correspond
% to the public key in the trusted server certificate.

valid_server_certificate_verify(
    Transcript,
    enc(hash(Transcript), server_sk)
) :-
    server_key_pair(server_pk, server_sk).

% --------------------------------------------------
% 7. Finished verification
% --------------------------------------------------

valid_server_finished(
    FinishedTranscript,
    Finished
) :-
    tls13_security_keys(
        keys(_, ServerHandshakeKey, _, _)
    ),

    finish_message(
        FinishedTranscript,
        ServerHandshakeKey,
        Finished
    ).

% --------------------------------------------------
% 8. Client server-authentication decision
% --------------------------------------------------

% The client accepts the server only if:
%   1. The server flight was delivered.
%   2. The certificate identifies the expected server.
%   3. CertificateVerify matches the handshake transcript.
%   4. Finished matches the server handshake key.

client_accepts_server(
    Certificate,
    CertificateVerify,
    Finished
) :-

    server_flight_delivered(
        Certificate,
        CertificateVerify,
        Finished
    ),

    valid_server_certificate(Certificate),

    server_cert_verify_transcript(
        cr,
        sr,
        client_x,
        server_y,
        server,
        server_pk,
        ca,
        CertificateTranscript
    ),

    valid_server_certificate_verify(
        CertificateTranscript,
        CertificateVerify
    ),

    server_finished_transcript(
        cr,
        sr,
        client_x,
        server_y,
        server,
        server_pk,
        ca,
        server_sk,
        FinishedTranscript
    ),

    valid_server_finished(
        FinishedTranscript,
        Finished
    ).

% --------------------------------------------------
% 8.1 Client handshake completion
% --------------------------------------------------

% The client completes its handshake only after successfully
% authenticating the server and validating the server Finished.
%
% The client then generates its own Finished message using
% its independently derived client handshake traffic key.

client_completes_handshake(
    Certificate,
    CertificateVerify,
    ServerFinished,
    EncryptedClientFinished
) :-

    % Authenticate the server and validate its Finished.
    client_accepts_server(
        Certificate,
        CertificateVerify,
        ServerFinished
    ),

    % Reconstruct the server handshake transcript.
    server_finished_transcript(
        cr,
        sr,
        client_x,
        server_y,
        server,
        server_pk,
        ca,
        server_sk,
        ServerTranscript
    ),

    % Derive the client's handshake traffic key.
    tls13_security_keys(
        keys(ClientHandshakeKey, _, _, _)
    ),

    % Generate and encrypt the client's Finished message.
    tls13_client_finished(
        ServerTranscript,
        ServerFinished,
        ClientHandshakeKey,
        EncryptedClientFinished
    ).

% --------------------------------------------------
% 8.2 Server validates client Finished
% --------------------------------------------------

server_accepts_client_finished(EncryptedClientFinished) :-

    % Reconstruct the server handshake transcript.
    server_finished_transcript(
        cr,
        sr,
        client_x,
        server_y,
        server,
        server_pk,
        ca,
        server_sk,
        ServerTranscript
    ),

    % Derive both handshake traffic keys.
    tls13_security_keys(
        keys(ClientHandshakeKey, ServerHandshakeKey, _, _)
    ),

    % Generate the expected server Finished.
    server_finished(
        ServerTranscript,
        ServerHandshakeKey,
        ServerFinished
    ),

    % Generate the expected encrypted client Finished.
    tls13_client_finished(
        ServerTranscript,
        ServerFinished,
        ClientHandshakeKey,
        ExpectedEncryptedClientFinished
    ),

    % Accept only the expected client Finished.
    EncryptedClientFinished =
        ExpectedEncryptedClientFinished.

% --------------------------------------------------
% 8.3 Client sends application data
% --------------------------------------------------

client_sends_application_data(
    Plaintext,
    EncryptedClientFinished,
    EncryptedApplicationData
) :-

    % Construct the genuine server authentication data.
    honest_server_authentication(
        Certificate,
        CertificateVerify,
        ServerFinished
    ),

    % Complete server authentication and client handshake.
    client_completes_handshake(
        Certificate,
        CertificateVerify,
        ServerFinished,
        EncryptedClientFinished
    ),

    % Derive the client application traffic key.
    tls13_security_keys(
        keys(_, _, ClientApplicationKey, _)
    ),

    % Encrypt the application data.
    EncryptedApplicationData =
        enc(Plaintext, ClientApplicationKey).

% --------------------------------------------------
% 8.4 Server receives client application data
% --------------------------------------------------

server_receives_client_application_data(
    EncryptedClientFinished,
    EncryptedApplicationData,
    Plaintext
) :-

    % The server must first accept the client's Finished.
    server_accepts_client_finished(
        EncryptedClientFinished
    ),

    % Derive the client application traffic key.
    tls13_security_keys(
        keys(_, _, ClientApplicationKey, _)
    ),

    % Decrypt using the client-to-server application key.
    EncryptedApplicationData =
        enc(Plaintext, ClientApplicationKey).

% --------------------------------------------------
% 8.5 Server sends application data
% --------------------------------------------------

server_sends_application_data(
    EncryptedClientFinished,
    Plaintext,
    EncryptedApplicationData
) :-

    % The server must first accept the client's Finished.
    server_accepts_client_finished(
        EncryptedClientFinished
    ),

    % Derive the server-to-client application traffic key.
    tls13_security_keys(
        keys(_, _, _, ServerApplicationKey)
    ),

    % Encrypt the application data with SAK.
    EncryptedApplicationData =
        enc(Plaintext, ServerApplicationKey).


% --------------------------------------------------
% 8.6 Client receives server application data
% --------------------------------------------------

client_receives_server_application_data(
    Certificate,
    CertificateVerify,
    ServerFinished,
    EncryptedApplicationData,
    Plaintext
) :-

    % The client must authenticate the server and
    % successfully complete its handshake.
    client_completes_handshake(
        Certificate,
        CertificateVerify,
        ServerFinished,
        _
    ),

    % Derive the server-to-client application traffic key.
    tls13_security_keys(
        keys(_, _, _, ServerApplicationKey)
    ),

    % Decrypt using SAK.
    EncryptedApplicationData =
        enc(Plaintext, ServerApplicationKey).

% --------------------------------------------------
% 9. Construct the honest server authentication data
% --------------------------------------------------

honest_server_authentication(
    Certificate,
    CertificateVerify,
    Finished
) :-

    certificate(
        server,
        server_pk,
        ca,
        Certificate
    ),

    server_cert_verify_transcript(
        cr,
        sr,
        client_x,
        server_y,
        server,
        server_pk,
        ca,
        CertificateTranscript
    ),

    server_certificate_verify(
        CertificateTranscript,
        server_sk,
        CertificateVerify
    ),

    server_finished_transcript(
        cr,
        sr,
        client_x,
        server_y,
        server,
        server_pk,
        ca,
        server_sk,
        FinishedTranscript
    ),

    tls13_security_keys(
        keys(_, ServerHandshakeKey, _, _)
    ),

    server_finished(
        FinishedTranscript,
        ServerHandshakeKey,
        Finished
    ).

% --------------------------------------------------
% 10. Intruder security properties
% --------------------------------------------------

% Mallory must not learn the server handshake key.
server_handshake_key_secret :-
    not intruder_knows(
        hash(dh_secret(client_x, server_y),
             's hs traffic',
             cr,
             sr)
    ).

% Mallory must not learn the client handshake key.
client_handshake_key_secret :-
    not intruder_knows(
        hash(dh_secret(client_x, server_y),
             'c hs traffic',
             cr,
             sr)
    ).

% Mallory must not learn either application key.
application_keys_secret :-
    not intruder_knows(
        hash('c ap traffic',
             cr,
             sr,
             hash(dh_secret(client_x, server_y), derived))
    ),

    not intruder_knows(
        hash('s ap traffic',
             cr,
             sr,
             hash(dh_secret(client_x, server_y), derived))
    ).
