#include 'intruder.pl'.

% Mallory knows Alice and Bob's public key.
% She constructs a pair and encrypts it using Bob's key.

?- knows(
       mallory,
       enc(msg(alice, bob), pubk(bob)),
       [step, step]
   ).