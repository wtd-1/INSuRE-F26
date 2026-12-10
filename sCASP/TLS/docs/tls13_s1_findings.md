# TLS 1.3 S1 Agreement: Findings and CPSA Comparison

**Status:** Working research notes\
**Last updated:** 2026-12-10\
**Implementation:** s(CASP) symbolic model\
**Reference:** MITRE CPSA `reference/tls13_final.scm`

> This document records implementation decisions and observed test
> results. It distinguishes successful bounded test executions from
> general security proofs. Update it as the CPSA comparison and
> additional attacker analyses are completed.

## 1. Objective and scope

The project models the server-authenticated TLS 1.3 handshake and
application-data exchange in s(CASP), then compares the model with the
MITRE CPSA reference protocol and its S1 shape analysis.

The current S1 target is client-to-server agreement. The CPSA goal
describes a client strand at height 5 and a server strand at height 4.
The client completes its trace through sending an application request
and receiving an application response; the server is required to reach
the prefix through receiving the application request. The server does
not need to send the application response to satisfy this particular S1
correspondence.

This is server-authenticated TLS, not mutual TLS.

## 2. CPSA reference model

The reference protocol is in `reference/tls13_final.scm`.

### Client role

The client trace contains: 1. TLS handshake send/receive events,
including client and server randoms, DH shares, server identity, signing
key, certificate authority, and handshake-secret structure. 2. Sending
an encrypted application request under the client application key. 3.
Receiving an encrypted application response under the server application
key.

The client generates its DH exponent (`x`).

### Server role

The server trace contains: 1. The corresponding TLS handshake
receive/send events. 2. Receiving the encrypted application request
under the client application key. 3. Sending the encrypted application
response under the server application key.

The server generates its DH exponent (`y`).

### S1 goal

The S1 goal asks whether a completed client strand at height 5 has a
matching server strand at height 4. The correspondence requires
agreement on the client/server randoms, signing public key, server
identity, certificate authority, and both DH exponents, with the stated
non-compromise and uniqueness assumptions.

The exact CPSA goal remains the authority for the formal correspondence
conditions. This summary is explanatory and should be checked against
the source when the comparison section is completed.

## 3. s(CASP) implementation

The implementation is split into separate model files so the base
handshake/MITM model remains unchanged.

### Base handshake and authentication

Base model: `src/tls13_agreement_cpsa_s1_dh_mitm.pl`

The model includes: - Client and server DH-share and shared-secret
relations. - Symbolic derivation of client/server handshake keys and
application keys. - Server certificate trust and issuance assumptions. -
A symbolic authorization relation for the server's signature over the
handshake context. - Client-side server-flight validation and
ClientFinished construction/validation. - An intruder/network packet
interface with interception, forwarding, dropping, replay, and delivery
predicates.

The authentication environment is represented by explicit
facts/relations such as: - `s1_trusted_ca/1` -
`s1_ca_issued_certificate/4` - `s1_authorized_signature/8`

These are environmental authorization assumptions in the model; they
should not be described as cryptographic operations performed by the
intruder.

### Application-data extension

Model: `src/tls13_agreement_cpsa_s1_dh_mitm_appdata.pl`

The extension models: - Client generation of ClientFinished and an
encrypted application request. - Server validation of ClientFinished. -
Server validation and receipt of the encrypted application request. -
Server generation of an encrypted application response using the server
application key. - Client validation and receipt of the encrypted
response. - An application-data correspondence event that relates the
client response event and server request event.

A previous version of the response predicate used hardcoded session
values and did not properly bind the transcript and server application
key. The revised predicate, `s1_server_send_response_after_request/7`,
derives the response key from the actual server state and requires
successful request receipt before constructing the response.

### Packet-aware application-data extension

Model: `src/tls13_agreement_cpsa_s1_dh_mitm_appdata_packet.pl`

This layer wraps the application-data operations in the existing packet
abstraction. It models separate packets for ClientFinished, the
application request, and the application response, and requires the
appropriate packet to be delivered before the receiving endpoint
processes it.

The packet layer is an abstract network-flow model. It is not a concrete
TLS record-layer implementation.

## 4. Test execution record

### Application-data suite

Test file: `tests/test_tls13_cpsa_s1_dh_mitm_appdata.pl`

Command executed from the TLS repository root:

``` powershell
& $scasp -s 0 `
    .\src\tls13_terms.pl `
    .\src\tls13_intruder.pl `
    .\src\tls13_agreement_cpsa_s1_dh_mitm.pl `
    .\src\tls13_agreement_cpsa_s1_dh_mitm_appdata.pl `
    .\tests\test_tls13_cpsa_s1_dh_mitm_appdata.pl
```

Aggregate query:

``` prolog
test_tls13_cpsa_s1_dh_mitm_appdata_all.
```

**Observed result:** s(CASP) returned `true` and produced answer models
containing the aggregate test predicate and all four component test
predicates:

  -----------------------------------------------------------------------------------------------------
  Test predicate                                        Intended check          Observed
  ----------------------------------------------------- ----------------------- -----------------------
  `test_s1_appdata_honest_exchange`                     Honest application-data Present in successful
                                                        exchange                model

  `test_s1_appdata_rejects_invalid_client_finished`     Reject invalid          Present in successful
                                                        ClientFinished          model

  `test_s1_appdata_rejects_wrong_application_key`       Reject use of the wrong Present in successful
                                                        application key         model

  `test_s1_appdata_response_requires_request_receipt`   Do not produce a        Present in successful
                                                        response without an     model
                                                        accepted request        
  -----------------------------------------------------------------------------------------------------

The answer model also contains the application-data correspondence term
and the client/server application-key derivations. The captured run
produced multiple answer models; this is recorded as an observation, not
interpreted as a failure.

### Packet-aware suite

Test file: `tests/test_tls13_cpsa_s1_dh_mitm_appdata_packet.pl`

Command:

``` powershell
& $scasp -s 0 `
    .\src\tls13_terms.pl `
    .\src\tls13_intruder.pl `
    .\src\tls13_agreement_cpsa_s1_dh_mitm.pl `
    .\src\tls13_agreement_cpsa_s1_dh_mitm_appdata.pl `
    .\src\tls13_agreement_cpsa_s1_dh_mitm_appdata_packet.pl `
    .\tests\test_tls13_cpsa_s1_dh_mitm_appdata_packet.pl
```

Aggregate query:

``` prolog
test_tls13_cpsa_s1_dh_mitm_appdata_packet_all.
```

**Observed result:** the packet-aware aggregate query returned `true`.
The answer model included the honest packet exchange and the
intercepted-request rejection test. The model output showed packet
interception, forwarding, and delivery, including delivery of the
application request before server processing and delivery of the
response before client processing.

The full raw s(CASP) output should be retained separately if detailed
trace-level evidence is needed.

## 5. Current findings

At this stage, the implementation and test runs support the following
limited conclusions:

1.  The revised application-data predicates can represent an honest
    request/response exchange in the tested scenario.
2.  The server response predicate is tied to successful request receipt
    and derives the server application key from the session state rather
    than hardcoded session constants.
3.  The packet-aware extension can represent delivery of the relevant
    handshake and application-data packets.
4.  The packet test rejects the tested case in which the application
    request remains intercepted rather than being forwarded and
    delivered.

These are test-level observations. They do not yet establish that all
possible attacker traces satisfy the intended authentication property.

## 6. CPSA comparison --- pending

This section will be completed after a direct, predicate-by-predicate
and event-by-event comparison with `reference/tls13_final.scm`.

Planned comparison points: - CPSA client and server role variables and
traces. - CPSA client height 5 and server height 4. - Mapping of CPSA
`TLS` handshake event to the s(CASP) client/server handshake
predicates. - Mapping of CPSA ClientFinished and application-data key
derivations. - Mapping of encrypted request and response events. -
Mapping of CPSA uniqueness and non-compromise assumptions to s(CASP)
constraints and environmental facts. - Whether the s(CASP)
application-data correspondence represents the same S1 claim, or only a
related event-term correspondence. - Any differences in attacker
capabilities, trace ordering, freshness, and strand/session identity.

No equivalence claim between the CPSA and s(CASP) models is made yet.

## 7. Modeling limitations and cautions

-   `enc(Message, Key)` is symbolic encryption notation. It does not
    implement TLS 1.3 AEAD, nonce construction, record sequence numbers,
    or tag verification.
-   Hash and key-derivation terms are symbolic abstractions, not a
    complete executable implementation of the TLS 1.3 key schedule.
-   Certificate and signature authorization are represented by explicit
    environmental relations. Their presence does not constitute a formal
    model of certificate-path validation or a concrete signature
    algorithm.
-   The current tests cover selected scenarios. They are not exhaustive
    exploration of all attacker behaviors.
-   A successful s(CASP) query establishes the modeled query result
    under the loaded program and assumptions; it should not be described
    as a universal security proof unless the query and attacker model
    support that claim.
-   The packet abstraction models
    sent/intercepted/forwarded/delivered/dropped/replayed states, not
    real network sockets or TLS records.

## 8. Next steps

1.  Complete the direct S1 comparison against
    `reference/tls13_final.scm`.
2.  Identify any CPSA assumptions that are missing, stronger, or weaker
    in the s(CASP) model.
3.  Add targeted attacker tests for replay, cross-session message
    substitution, and DH-share substitution where these are not already
    adequately covered.
4.  Formulate a correspondence query that states the intended S1
    property directly, rather than relying only on an honest-exchange
    test.
5.  Preserve the base model and tests; continue using separate revision
    files for extensions and experiments.

## 9. Revision history

  -----------------------------------------------------------------------
  Date                                Update
  ----------------------------------- -----------------------------------
  2026-12-10                          Initial findings document created
                                      after successful application-data
                                      and packet-aware test runs. CPSA
                                      comparison left pending.

  -----------------------------------------------------------------------

### S1 Counterexample Baseline and Server-Prefix Discrepancy

The S1 counterexample test successfully produces a model using `s1_cpsa_s1_counterexample/1`. The resulting trace includes client handshake completion, transmission of encrypted application data, and receipt of an application-data response. However, `s1_cpsa_server_prefix_exists/1` is false for the resulting client trace.

A separate server-prefix reconstruction test can produce a server execution using the same handshake parameters, but under a different server run identifier. This exposes an unresolved discrepancy between independent server-prefix reconstruction and the counterexample evaluation.

**Status:** Counterexample reproduced. Server-prefix correspondence remains unresolved. This is not yet sufficient to establish a protocol-level attack or a definitive CPSA–s(CASP) equivalence result.

**Next steps:**
- Investigate server run identifiers and execution-state correspondence.
- Determine why the independently reconstructed server prefix does not satisfy the counterexample's prefix predicate.
- Reevaluate the counterexample after resolving this discrepancy.

**Result artifact:** `docs/results/cpsa-s1-counterexample-baseline.txt`