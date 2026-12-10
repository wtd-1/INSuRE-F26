% ==========================================================
% Bounded two-run injective agreement check for TLS 1.3
%
% Load after tls13_terms.pl, tls13_roles.pl, and tls13_agreement.pl.
% Kept separate from the baseline agreement model.
%
% This checks two completed client/server runs:
% - distinct client completion events;
% - each ClientFinished accepted by its matching server state;
% - distinct matching server completion events;
% - cross-session ClientFinished values rejected by the other server.
%
% This is a bounded two-run check, not a universal proof over arbitrary
% sessions or arbitrary network schedules.
% ==========================================================

agreement_injective_pair(
    ClientState1, ServerState1,
    ClientState2, ServerState2
) :-
    agreement_client_completion(
        ClientState1, ClientEvent1, ClientFinished1
    ),
    agreement_client_completion(
        ClientState2, ClientEvent2, ClientFinished2
    ),

    not (ClientEvent1 = ClientEvent2),

    agreement_server_accept_client_finished(
        ServerState1, ClientFinished1, ServerEvent1
    ),
    agreement_server_accept_client_finished(
        ServerState2, ClientFinished2, ServerEvent2
    ),

    ClientEvent1 =
        client_completed(RunID1, CR1, SR1, CX1, SY1,
                         Server1, ServerPK1, CA1),
    ServerEvent1 =
        server_completed(RunID1, CR1, SR1, CX1, SY1,
                         Server1, ServerPK1, CA1),

    ClientEvent2 =
        client_completed(RunID2, CR2, SR2, CX2, SY2,
                         Server2, ServerPK2, CA2),
    ServerEvent2 =
        server_completed(RunID2, CR2, SR2, CX2, SY2,
                         Server2, ServerPK2, CA2),

    not (ServerEvent1 = ServerEvent2),

    not agreement_server_accept_client_finished(
        ServerState1,
        ClientFinished2,
        server_completed(RunID1, CR1, SR1, CX1, SY1,
                         Server1, ServerPK1, CA1)
    ),
    not agreement_server_accept_client_finished(
        ServerState2,
        ClientFinished1,
        server_completed(RunID2, CR2, SR2, CX2, SY2,
                         Server2, ServerPK2, CA2)
    ).
