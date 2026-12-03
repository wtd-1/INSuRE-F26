test_reject_modified_client_handshake :-

    honest_server_authentication(
        Certificate,
        CertificateVerify,
        _CorrectServerFinished
    ),

    not client_completes_handshake(
        Certificate,
        CertificateVerify,
        mallory_finished,
        _
    ).

?- test_reject_modified_client_handshake.
