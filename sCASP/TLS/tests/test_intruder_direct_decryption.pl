network_message(enc(protected_secret, unknown_session_key)).

% Mallory does not initially know the session key.
initial_knowledge(mallory, gen).

% Direct decryption requires explicit knowledge of the key.
intruder_knows(protected_secret) :-
    network_message(enc(protected_secret, Key)),
    initial_knowledge(mallory, Key).

test_protection_without_key :-
    not intruder_knows(protected_secret).

?- test_protection_without_key.
