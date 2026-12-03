network_message(enc(protected_secret, unknown_session_key)).

% Mallory does not initially know the session key.
initial_knowledge(mallory, unknown_session_key).

% Direct decryption requires explicit knowledge of the key.
intruder_knows(protected_secret) :-
    network_message(enc(protected_secret, Key)),
    initial_knowledge(mallory, Key).

test_protection_with_key :-
    not intruder_knows(protected_secret).

?- test_protection_with_key.


test_protection_with_key :-
    intruder_knows(protected_secret).

?- test_protection_with_key.
