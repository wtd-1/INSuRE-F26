test_client_finished_contents :-

    honest_server_authentication(
        Certificate,
        CertificateVerify,
        ServerFinished
    ),

    client_completes_handshake(
        Certificate,
        CertificateVerify,
        ServerFinished,
        enc(ClientFinished, ClientHandshakeKey)
    ),

    server_finished_transcript(
        cr, sr, client_x, server_y,
        server, server_pk, ca, server_sk,
        ServerTranscript
    ),

    tls13_security_keys(
        keys(ExpectedClientHandshakeKey, _, _, _)
    ),

    ClientHandshakeKey = ExpectedClientHandshakeKey,

    client_finished(
        ServerTranscript,
        ServerFinished,
        ExpectedClientHandshakeKey,
        ClientFinished
    ).

?- test_client_finished_contents.
