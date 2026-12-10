% CPSA S1 assumptions overlay for the TLS 1.3 symbolic s(CASP) model.
%
% Load after:
%   tls13_terms.pl
%   tls13_intruder.pl
%   tls13_agreement_cpsa_s1_dh_mitm.pl
%   tls13_agreement_cpsa_s1_dh_mitm_appdata.pl
%   tls13_agreement_cpsa_s1_dh_mitm_appdata_s1.pl
%
% This file does not modify the existing base model or trace-shape model.
% It adds explicit CPSA assumption guards and a guarded S1 witness relation.
%
% IMPORTANT:
% Freshness predicates are environment attestations for a particular run.
% They do not independently prove global uniqueness across every possible run.
% The key checks are Dolev-Yao knowledge restrictions, not computational
% cryptography or a concrete certificate-validation implementation.

% ------------------------------------------------------------------
% 1. Explicit CPSA freshness assumptions for a client strand
% ------------------------------------------------------------------
%
% The environment must supply both facts for a qualifying client run:
%   s1_cpsa_client_random_fresh(CR, ClientRun).
%   s1_cpsa_client_exponent_fresh(ClientExponent, ClientRun).

s1_cpsa_client_freshness(ClientRun, CR, ClientExponent) :-
    s1_cpsa_client_random_fresh(CR, ClientRun),
    s1_cpsa_client_exponent_fresh(ClientExponent, ClientRun).

% ------------------------------------------------------------------
% 2. Explicit CPSA non-compromise assumptions
% ------------------------------------------------------------------
%
% CPSA assumptions:
%   (non (invk spk))
%   (non (privk ca))
%
% Mallory must not derive the inverse/private signing key for ServerPK
% or the CA private key under the loaded Dolev-Yao intruder model.

s1_cpsa_noncompromise(ServerPK, CA) :-
    not knows(mallory, invk(ServerPK)),
    not knows(mallory, privk(CA)).

% This helper is used by the tests to exercise the non-compromise
% condition against a finite hypothetical attacker-knowledge set.
s1_cpsa_list_contains(Item, [Item|_]).
s1_cpsa_list_contains(Item, [_|Tail]) :-
    s1_cpsa_list_contains(Item, Tail).

s1_cpsa_noncompromise_under_knowledge(ServerPK, CA, KnownKeys) :-
    not s1_cpsa_list_contains(invk(ServerPK), KnownKeys),
    not s1_cpsa_list_contains(privk(CA), KnownKeys).

% ------------------------------------------------------------------
% 3. Combined CPSA client-side assumptions
% ------------------------------------------------------------------

s1_cpsa_client_assumptions(ClientRun, CR, ClientExponent,
                           ServerPK, CA) :-
    s1_cpsa_client_freshness(ClientRun, CR, ClientExponent),
    s1_cpsa_noncompromise(ServerPK, CA).

% ------------------------------------------------------------------
% 4. Guarded CPSA S1 correspondence witness
% ------------------------------------------------------------------
%
% This is a witness relation for a supplied client trace and server event.
% A successful query does NOT by itself prove the universal CPSA theorem
% over all possible strands or attacker traces.

s1_cpsa_s1_goal(ClientTrace, ServerPrefixEvent) :-
    ClientTrace =
        client_s1_trace(
            client_sent_request(
                ClientRun, CR, _SR,
                ClientDHPublic, _ServerDHPublic,
                _Server, ServerPK, CA,
                _EncryptedClientFinished,
                _EncryptedRequest
            ),
            client_received_response(
                ClientRun, CR, _SR2,
                ClientDHPublic, _ServerDHPublic2,
                _Server2, ServerPK, CA,
                _Response
            )
        ),
    ClientDHPublic = exp(gen, ClientExponent),
    s1_cpsa_client_assumptions(
        ClientRun, CR, ClientExponent, ServerPK, CA
    ),
    s1_cpsa_s1_correspondence(ClientTrace, ServerPrefixEvent).

% ------------------------------------------------------------------
% 5. Diagnostic predicate
% ------------------------------------------------------------------
%
% Checks only the client trace's CPSA field structure. Assumptions and
% matching server-prefix existence are checked separately.

s1_cpsa_client_trace_fields(
    ClientTrace, ClientRun, CR, SR, ClientExponent, ServerExponent,
    Server, ServerPK, CA
) :-
    ClientTrace =
        client_s1_trace(
            client_sent_request(
                ClientRun, CR, SR,
                exp(gen, ClientExponent),
                exp(gen, ServerExponent),
                Server, ServerPK, CA,
                _EncryptedClientFinished,
                _EncryptedRequest
            ),
            client_received_response(
                ClientRun, CR, SR,
                exp(gen, ClientExponent),
                exp(gen, ServerExponent),
                Server, ServerPK, CA,
                _Response
            )
        ).
