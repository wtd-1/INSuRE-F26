?- server_handshake_key_secret,
   honest_server_authentication(Certificate, CertificateVerify, Finished),
   client_accepts_server(Certificate, CertificateVerify, Finished).
