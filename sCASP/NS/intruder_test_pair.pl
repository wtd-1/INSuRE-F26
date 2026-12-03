#include 'intruder.pl'.

% Mallory knows Alice and Bob.
% She should be able to construct a pair containing both.

?- knows(mallory, msg(alice, bob), [step]).