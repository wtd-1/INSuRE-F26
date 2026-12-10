% Bounded two-run injective-agreement witness.
% Load after tls13_terms.pl, tls13_roles.pl, and tls13_agreement.pl.
% Positive goals only: avoid negated unification / negated calls that
% caused comp_duals3/2 to fail in the previous version.
% Caller must supply two independently constructed sessions with
% distinct ground RunID values. This is not a universal proof.

agreement_injective_pair(ClientState1, ServerState1,
                          ClientState2, ServerState2) :-
    agreement_client_completion(ClientState1, ClientEvent1, ClientFinished1),
    agreement_client_completion(ClientState2, ClientEvent2, ClientFinished2),
    agreement_server_accept_client_finished(ServerState1, ClientFinished1, ServerEvent1),
    agreement_server_accept_client_finished(ServerState2, ClientFinished2, ServerEvent2),
    ClientEvent1 = client_completed(RunID1, CR1, SR1, CX1, SY1,
                                    Server1, ServerPK1, CA1),
    ServerEvent1 = server_completed(RunID1, CR1, SR1, CX1, SY1,
                                    Server1, ServerPK1, CA1),
    ClientEvent2 = client_completed(RunID2, CR2, SR2, CX2, SY2,
                                    Server2, ServerPK2, CA2),
    ServerEvent2 = server_completed(RunID2, CR2, SR2, CX2, SY2,
                                    Server2, ServerPK2, CA2).
