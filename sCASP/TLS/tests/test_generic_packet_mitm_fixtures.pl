% Minimal fixtures for the bounded generic packet MITM test.

s1_trusted_ca(ca).
s1_ca_issued_certificate(ca, server, server_pk, cert_token_server_ca).

initial_knowledge(mallory, mallory_to_server_x).
initial_knowledge(mallory, mallory_to_client_y).

s1_authorized_signature(
    server, server_pk, cr_mitm, sr_mitm,
    exp(gen, mallory_to_server_x),
    exp(gen, server_y_mitm),
    cert_token_server_ca, sig_token_mitm
).



network_message(no_global_payloads_in_this_test).
