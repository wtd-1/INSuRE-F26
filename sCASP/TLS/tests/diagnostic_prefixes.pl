test_tls13_secrecy_then_auth :-
    test_application_key_secrecy,
    test_handshake_key_secrecy,
    test_honest_server_authentication,
    test_public_dh_observation.