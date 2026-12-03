% ============================================================
% Needham-Schroeder Public-Key Protocol
% Protocol Execution and Network Model
%
% Reference: MITRE CPSA tst/ns.scm
% ============================================================

#include 'intruder.pl'.

% ------------------------------------------------------------
% 1. Protocol messages
% ------------------------------------------------------------

% Message 1:
% Alice -> Bob
% {Na, Alice}_Kb

message_1(
    enc(msg(na, alice), pubk(bob))
).

% Message 2:
% Bob -> Alice
% {Na, Nb}_Ka

message_2(
    enc(msg(na, nb), pubk(alice))
).

% Message 3:
% Alice -> Bob
% {Nb}_Kb

message_3(
    enc(nb, pubk(bob))
).

% ------------------------------------------------------------
% 2. Honest network transmissions
% ------------------------------------------------------------

% Alice sends message 1 to Bob.

network_send(
    alice,
    bob,
    enc(msg(na, alice), pubk(bob))
).

% Bob sends message 2 to Alice.

network_send(
    bob,
    alice,
    enc(msg(na, nb), pubk(alice))
).

% Alice sends message 3 to Bob.

network_send(
    alice,
    bob,
    enc(nb, pubk(bob))
).

% ------------------------------------------------------------
% 3. Normal network delivery
% ------------------------------------------------------------

% Messages sent by honest participants can be delivered
% to their intended recipients.

network_deliver(Sender, Receiver, Message) :-
    network_send(Sender, Receiver, Message).

% ------------------------------------------------------------
% 4. Intruder interception
% ------------------------------------------------------------

% Mallory can intercept messages transmitted over
% the network.

intercepted(mallory, Message) :-
    network_send(_, _, Message).

% ------------------------------------------------------------
% 5. Intruder forwarding
% ------------------------------------------------------------

% Mallory can forward a message that she has intercepted.
% The forwarding destination is explicit.

intruder_forward(mallory, Receiver, Message) :-
    intercepted(mallory, Message),
    knows(mallory, Message, []).

% ------------------------------------------------------------
% 6. Test predicates
% ------------------------------------------------------------

% Verify that all three protocol messages exist.

protocol_messages_defined :-
    message_1(_),
    message_2(_),
    message_3(_).

% Verify that Mallory can intercept message 1.

interception_test :-
    message_1(M),
    intercepted(mallory, M),
    knows(mallory, M, []).