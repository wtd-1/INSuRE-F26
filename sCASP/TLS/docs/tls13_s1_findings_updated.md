# TLS 1.3 S1 Agreement: Findings and CPSA Comparison

**Status:** Working research notes  
**Last updated:** 2026-12-10  
**Implementation:** s(CASP) symbolic model  
**Reference:** MITRE CPSA `reference/tls13_final.scm`

> This document records implementation decisions and observed test results. It distinguishes successful bounded test executions from general security proofs. Update it as the CPSA comparison and additional attacker analyses are completed.

## 1. Objective and scope

The project models the server-authenticated TLS 1.3 handshake and application-data exchange in s(CASP), then compares the model with the MITRE CPSA reference protocol and its S1 shape analysis.

The current S1 target is client-to-server agreement. The CPSA goal describes a client strand at height 5 and a server strand at height 4. The client completes its trace through sending an application request and receiving an application response; the server is required to reach the prefix through receiving the application request. The server does not need to send the application response to satisfy this particular S1 correspondence.

This is server-authenticated TLS, not mutual TLS.

## 2. CPSA reference model

The reference protocol is in `reference/tls13_final.scm`.

### Client role

The client trace contains:
1. TLS handshake send/receive events, including client and server randoms, DH shares, server identity, signing key, certificate authority, and handshake-secret structure.
2. Sending an encrypted application request under the client application key.
3. Receiving an encrypted application response under the server application key.

The client generates its DH exponent (`x`).

### Server role

The server trace contains:
1. The corresponding TLS handshake receive/send events.
2. Receiving the encrypted application request under the client application key.
3. Sending the encrypted application response under the server application key.

The server generates its DH exponent (`y`).

### S1 goal

The S1 goal asks whether a completed client strand at height 5 has a matching server strand at height 4. The correspondence requires agreement on the client/server randoms, signing public key, server identity, certificate authority, and both DH exponents, with the stated non-compromise and uniqueness assumptions.

The exact CPSA goal remains the authority for the formal correspondence conditions. This summary is explanatory and should be checked against the source when the comparison section is completed.

## 3. s(CASP) implementation

The implementation is split into separate model files so the base handshake/MITM model remains unchanged.

### Base handshake and authentication

Base model: `src/tls13_agreement_cpsa_s1_dh_mitm.pl`

The model includes:
- Client and server DH-share and shared-secret relations.
- Symbolic derivation of client/server handshake keys and application keys.
- Server certificate trust and issuance assumptions.
- A symbolic authorization relation for the server's signature over the handshake context.
- Client-side server-flight validation and ClientFinished construction/validation.
- An intruder/network packet interface with interception, forwarding, dropping, replay, and delivery predicates.

The authentication environment is represented by explicit facts/relations such as:
- `s1_trusted_ca/1`
- `s1_ca_issued_certificate/4`
- `s1_authorized_signature/8`

These are environmental authorization assumptions in the model; they should not be described as cryptographic operations performed by the intruder.

### Application-data extension

Model: `src/tls13_agreement_cpsa_s1_dh_mitm_appdata.pl`

The extension models:
- Client generation of ClientFinished and an encrypted application request.
- Server validation of ClientFinished.
- Server validation and receipt of the encrypted application request.
- Server generation of an encrypted application response using the server application key.
- Client validation and receipt of the encrypted response.
- An application-data correspondence event that relates the client response event and server request event.

A previous version of the response predicate used hardcoded session values and did not properly bind the transcript and server application key. The revised predicate, `s1_server_send_response_after_request/7`, derives the response key from the actual server state and requires successful request receipt before constructing the response.

### Packet-aware application-data extension

Model: `src/tls13_agreement_cpsa_s1_dh_mitm_appdata_packet.pl`

This layer wraps the application-data operations in the existing packet abstraction. It models separate packets for ClientFinished, the application request, and the application response, and requires the appropriate packet to be delivered before the receiving endpoint processes it.

The packet layer is an abstract network-flow model. It is not a concrete TLS record-layer implementation.

### CPSA S1 trace-shape extension

Model: `src/tls13_agreement_cpsa_s1_dh_mitm_appdata_s1.pl`  
Test: `tests/test_tls13_cpsa_s1_dh_mitm_appdata_s1.pl`

This separate extension groups the client's application-request-send event and application-response-receive event into a single client trace representation. Its S1 correspondence predicate then matches that grouped client trace with a server request-receive event. The matching requires the same encrypted request as well as matching session parameters.

This improves the trace shape represented by the earlier application-data correspondence, which did not itself include the client's request-send event. The extension is a trace-shape relation and test fixture; it is not, by itself, a universally quantified proof of injective agreement.

## 4. Test execution record

### 4.1 Application-data suite

Test file: `tests/test_tls13_cpsa_s1_dh_mitm_appdata.pl`

Command executed from the TLS repository root (writes the complete console output to `docs/results/` while also displaying it):

```powershell
New-Item -ItemType Directory -Force .\docs\results | Out-Null

& $scasp -s 0 `
    .\src\tls13_terms.pl `
    .\src\tls13_intruder.pl `
    .\src\tls13_agreement_cpsa_s1_dh_mitm.pl `
    .\src\tls13_agreement_cpsa_s1_dh_mitm_appdata.pl `
    .\tests\test_tls13_cpsa_s1_dh_mitm_appdata.pl 2>&1 |
    Tee-Object -FilePath .\docs\results\appdata-suite.txt

Aggregate query:

```prolog
test_tls13_cpsa_s1_dh_mitm_appdata_all.
```

**Previously recorded observed result:** s(CASP) returned `true` and produced answer models containing the aggregate test predicate and all four component test predicates:

| Test predicate | Intended check | Recorded observation |
|---|---|---|
| `test_s1_appdata_honest_exchange` | Honest application-data exchange | Present in successful model |
| `test_s1_appdata_rejects_invalid_client_finished` | Reject invalid ClientFinished | Present in successful model |
| `test_s1_appdata_rejects_wrong_application_key` | Reject use of the wrong application key | Present in successful model |
| `test_s1_appdata_response_requires_request_receipt` | Do not produce a response without an accepted request | Present in successful model |

The answer model also contained the application-data correspondence term and the client/server application-key derivations. The captured run produced multiple answer models; this is recorded as an observation, not interpreted as a failure.

### 4.2 Packet-aware suite

Test file: `tests/test_tls13_cpsa_s1_dh_mitm_appdata_packet.pl`

Command (writes the complete console output to `docs/results/` while also displaying it):

```powershell
New-Item -ItemType Directory -Force .\docs\results | Out-Null

& $scasp -s 0 `
    .\src\tls13_terms.pl `
    .\src\tls13_intruder.pl `
    .\src\tls13_agreement_cpsa_s1_dh_mitm.pl `
    .\src\tls13_agreement_cpsa_s1_dh_mitm_appdata.pl `
    .\src\tls13_agreement_cpsa_s1_dh_mitm_appdata_packet.pl `
    .\tests\test_tls13_cpsa_s1_dh_mitm_appdata_packet.pl 2>&1 |
    Tee-Object -FilePath .\docs\results\appdata-packet-suite.txt

Aggregate query:

```prolog
test_tls13_cpsa_s1_dh_mitm_appdata_packet_all.
```

**Previously recorded observed result:** the packet-aware aggregate query returned `true`. The answer model included the honest packet exchange and the intercepted-request rejection test. The model output showed packet interception, forwarding, and delivery, including delivery of the application request before server processing and delivery of the response before client processing.

The full raw s(CASP) output should be retained separately if detailed trace-level evidence is needed.

### 4.3 CPSA S1 trace-shape suite

Test file: `tests/test_tls13_cpsa_s1_dh_mitm_appdata_s1.pl`

Command executed from the TLS repository root (writes the complete console output to `docs/results/` while also displaying it):

```powershell
New-Item -ItemType Directory -Force .\docs\results | Out-Null

& $scasp -s 0 `
    .\src\tls13_terms.pl `
    .\src\tls13_intruder.pl `
    .\src\tls13_agreement_cpsa_s1_dh_mitm.pl `
    .\src\tls13_agreement_cpsa_s1_dh_mitm_appdata.pl `
    .\src\tls13_agreement_cpsa_s1_dh_mitm_appdata_s1.pl `
    .\tests\test_tls13_cpsa_s1_dh_mitm_appdata_s1.pl 2>&1 |
    Tee-Object -FilePath .\docs\results\appdata-s1-trace-suite.txt

Aggregate query:

```prolog
test_tls13_cpsa_s1_dh_mitm_appdata_s1_all.
```

**Observed result from the captured run (2026-12-10):** s(CASP) returned `true`. It produced one answer model in approximately `0.016 sec`, followed by `% No bindings` and `true`. The answer model contained the aggregate predicate and both component test predicates:

| Test predicate | Intended check | Evidence in answer model |
|---|---|---|
| `test_s1_cpsa_trace_correspondence_honest` | An honest client full trace corresponds to a server request-receive event | Present; a positive `s1_cpsa_s1_correspondence(client_s1_trace(...), server_received_request(...))` term is present |
| `test_s1_cpsa_trace_correspondence_rejects_different_request` | A server event carrying a different encrypted request does not correspond to the client's trace | Present; the model contains `not s1_cpsa_s1_correspondence(...)` for the mismatched request |

The positive correspondence term uses the same encrypted application-request term on the client and server sides. The negative case uses `enc(different_request, ...)` for the server event, while the client trace contains the ciphertext for `s1_request`. The model therefore records both the matching case and the deliberately mismatched case.

This is direct evidence for the behavior of the implemented correspondence predicate in these two constructed scenarios. It does not show that all possible completed client traces have matching server prefixes. The captured output is the execution evidence for this suite; retain the raw console output alongside the test source for reproducibility.

### Saving test output

The test commands above use PowerShell's `Tee-Object` so output is both visible in the terminal and saved as a text file. The `docs/results` directory is created automatically if it does not already exist. The filenames identify the suite that produced each log.

For future test commands, use the same pattern:

```powershell
New-Item -ItemType Directory -Force .\\docs\\results | Out-Null

& $scasp -s 0 <model-and-test-files> 2>&1 |
    Tee-Object -FilePath .\\docs\\results\\<descriptive-test-name>.txt
```

Run from the repository root. Use a new descriptive filename for each distinct suite or run rather than overwriting a previous log when preserving historical evidence matters.

## 5. Current findings

At this stage, the implementation and test runs support the following limited conclusions:

1. The revised application-data predicates can represent an honest request/response exchange in the tested scenario.
2. The server response predicate is tied to successful request receipt and derives the server application key from the session state rather than hardcoded session constants.
3. The packet-aware extension can represent delivery of the relevant handshake and application-data packets.
4. The packet test rejects the tested case in which the application request remains intercepted rather than being forwarded and delivered.
5. The S1 trace-shape extension groups the client's request-send and response-receive events and matches that trace to a server request-receive event in the honest test.
6. The S1 trace-shape test rejects the constructed correspondence case where the server event contains a different encrypted application request.

These are test-level observations. They do not yet establish that all possible attacker traces satisfy the intended authentication property or that the s(CASP) model is equivalent to the CPSA model.

## 6. CPSA comparison — in progress

The comparison must be completed through a direct, predicate-by-predicate and event-by-event review of `reference/tls13_final.scm`.

Comparison points:
- CPSA client and server role variables and traces.
- CPSA client height 5 and server height 4.
- Mapping of the CPSA `TLS` handshake event to the s(CASP) client/server handshake predicates.
- Mapping of CPSA ClientFinished and application-data key derivations.
- Mapping of encrypted request and response events.
- Mapping of CPSA uniqueness and non-compromise assumptions to s(CASP) constraints and environmental facts.
- Whether the s(CASP) application-data correspondence represents the same S1 claim, or only a related event-term correspondence.
- Differences in attacker capabilities, trace ordering, freshness, and strand/session identity.

The new trace-shape relation is closer to the CPSA S1 event structure because it includes both client application-data events and the server request-receive event. However, it remains a relation exercised by bounded tests, not a direct encoding and proof of CPSA's universally quantified goal.

No equivalence claim between the CPSA and s(CASP) models is made yet.

## 7. Modeling limitations and cautions

- `enc(Message, Key)` is symbolic encryption notation. It does not implement TLS 1.3 AEAD, nonce construction, record sequence numbers, or tag verification.
- Hash and key-derivation terms are symbolic abstractions, not a complete executable implementation of the TLS 1.3 key schedule.
- Certificate and signature authorization are represented by explicit environmental relations. Their presence does not constitute a formal model of certificate-path validation or a concrete signature algorithm.
- The current tests cover selected scenarios. They are not exhaustive exploration of all attacker behaviors.
- A successful s(CASP) query establishes the modeled query result under the loaded program and assumptions; it should not be described as a universal security proof unless the query and attacker model support that claim.
- The packet abstraction models sent/intercepted/forwarded/delivered/dropped/replayed states, not real network sockets or TLS records.
- The trace-shape suite constructs both an honest matching example and a specific mismatched-request example. It does not quantify over all possible client traces or all possible server strands.

## 8. Next steps

1. Complete the direct S1 comparison against `reference/tls13_final.scm`.
2. Identify any CPSA assumptions that are missing, stronger, or weaker in the s(CASP) model.
3. Add targeted attacker tests for replay, cross-session message substitution, and DH-share substitution where these are not already adequately covered.
4. Formulate a correspondence query that states the intended S1 property directly, rather than relying only on honest-exchange and negative-example tests.
5. Preserve the base model and tests; continue using separate revision files for extensions and experiments.
6. Retain raw console output for each test run, with the exact command, aggregate query, tool versions, and date, so that each documented result can be independently checked.

## 9. Revision history

| Date | Update |
|---|---|
| 2026-12-10 | Initial findings document created after successful application-data and packet-aware test runs. CPSA comparison left pending. |
| 2026-12-10 | Added S1 trace-shape extension results: aggregate query returned `true`; the answer model contained the positive honest correspondence and the negative different-request correspondence case. CPSA universal-property analysis remains pending. |
