#include 'protocol_execution.pl'.

% Mallory intercepts message 1 but should not
% recover Alice's nonce.

?- not knows(mallory, na, [step,step]).