---
title: Re-keying Mechanism for LAKE
abbrev: LAKE-Rekey
category: std

docname: draft-lopez-lake-rekey-latest
submissiontype: IETF
consensus: true
v: 3
area: "Security"
workgroup: "Lightweight Authenticated Key Exchange"
keyword:
 - LAKE
 - rekeying
 - key update
 - EAD
venue:
  group: "Lightweight Authenticated Key Exchange"
  type: "Working Group"
  mail: "lake@ietf.org"
  arch: "https://mailarchive.ietf.org/arch/browse/lake/"
  github: "francislopezg/lake-rekey-id"
  latest: "https://francislopezg.github.io/lake-rekey-id/draft-lopez-lake-rekey.html"

author:
  - name: Francisco Lopez-Gomez
    ins: F. Lopez-Gomez
    org: University of Murcia
    country: Spain
    email: francisco.lopezg@um.es
  - name: Rafa Marin-Lopez
    ins: R. Marin-Lopez
    org: University of Murcia
    country: Spain
    email: rafa@um.es
  - name: Gabriel Lopez-Millan
    ins: G. Lopez-Millan
    org: University of Murcia
    country: Spain
    email: gabilm@um.es
  - name: Ivan Alvarez-Belotto
    ins: I. Alvarez-Belotto
    org: University of Murcia
    country: Spain
    email: i.alvarezbelotto@um.es

normative:
  RFC2119:
  RFC8174:
  RFC8610:
  RFC8742:
  RFC8949:
  RFC9052:
  RFC9053:
  RFC9528:
  IANA-COSE-CURVES:
      title: "COSE Elliptic Curves"
      author:
        - org: IANA
      target: https://www.iana.org/assignments/cose/cose.xhtml#elliptic-curves
  ADDITIONAL-MESSAGES: I-D.selma-lake-additional-messages-00
informative:
  AUTH-KEM: I-D.ietf-lake-authkem-edhoc
  EDHOC-PSK: I-D.ietf-lake-edhoc-psk
  EDHOC-REKEY:
    title: "EDHOC-Rekey: A Lightweight Mechanism for Efficient Key Updates in EDHOC"
    author:
      - ins: F. Lopez-Gomez
        name: Francisco Lopez-Gomez
      - ins: R. Marin-Lopez
        name: Rafael Marin-Lopez
      - ins: G. Lopez-Millan
        name: Gabriel Lopez-Millan
    date: 2026
    seriesinfo:
      IEEE Internet of Things Journal: "vol. 13, no. 19, pp. 44904-44919"
      DOI: 10.1109/JIOT.2026.3717581
    target: https://doi.org/10.1109/JIOT.2026.3717581
  RFC7296:
  RFC8613:
  RFC9668:
  KUDOS: I-D.ietf-core-oscore-key-update-15
  IEEE802.15.9a:
      title: "IEEE Standard for Transport of Key Management Protocol (KMP) Datagrams -- Amendment 1: Additional Key Management Protocol"
      author:
        - org: IEEE
      date: 2026-04-10
      seriesinfo:
        IEEE Std: 802.15.9a-2026
      target: https://standards.ieee.org/ieee/802.15.9a/11837/
---

--- abstract

LAKE is a lightweight authenticated key exchange protocol designed for constrained environments. This document specifies LAKE-Rekey, a mechanism for refreshing the keying material established by a LAKE exchange without performing another full LAKE exchange. LAKE-Rekey uses two consecutive protected additional messages to exchange either fresh ephemeral Diffie-Hellman public keys or fresh nonces, from which updated keying material is derived. The DH-based variant introduces a new shared secret into the key update, while the nonce-based variant avoids public-key operations. Multiple successive rekeying exchanges can be performed during the lifetime of an established LAKE session.

--- middle

# Introduction

The Lightweight Authenticated Key Exchange (LAKE) protocol {{RFC9528}} provides an efficient means of authenticating two endpoints and establishing shared keying material. Applications may require periodic renewal of this keying material without incurring the cost of a new authenticated key exchange. This can be particularly relevant in constrained environments, where computational and communication resources are limited. Moreover, authenticated key exchanges employing Post-Quantum Cryptography (PQC) may introduce additional computational and communication overhead. Refreshing the keying material of an existing LAKE session can therefore reduce the need for repeated full authenticated key exchanges, while retaining the authentication established by the initial exchange.

Appendix H of {{RFC9528}} defines LAKE_KeyUpdate (named EDHOC_KeyUpdate in that RFC), which updates PRK_out using an application-specific context. However, this function does not define a mechanism for establishing that context between the authenticated endpoints. LAKE-Rekey specifies such a mechanism through an exchange of fresh contributions between the endpoints.

A two-message key update mechanism for EDHOC, called EDHOC-Rekey, was proposed and evaluated in {{EDHOC-REKEY}}. This document adapts that approach to the generic additional-message mechanism specified in {{ADDITIONAL-MESSAGES}}. Rather than defining dedicated rekey messages and message protection keys, LAKE-Rekey uses a single EAD item (REKEY_EAD) carried in two successive additional LAKE messages (message_n and message_(n+1)).

Two rekeying variants are defined: one based on ephemeral Diffie-Hellman (DH) and another based on nonces. The DH-based variant introduces a new shared secret into the key update, whereas the nonce-based variant avoids public-key operations. This two-variant design provides a trade-off between security and performance, reflecting approaches found in established mechanisms such as the IKEv2 Child SA rekeying, which supports an optional DH exchange, as well as lightweight key update mechanisms such as the nonce-based approach defined in OSCORE-KUDOS.

LAKE-Rekey operates on LAKE keying material and is independent of the protocol using that material. The need to refresh keying material may arise from the security requirements, lifetime policies, or key usage limits of protocols relying on LAKE for key establishment, such as OSCORE {{RFC8613}} or IEEE 802.15.4 through the use of LAKE as a Key Management Protocol (KMP) in {{IEEE802.15.9a}}.

LAKE-Rekey and OSCORE-KUDOS are complementary mechanisms, since the latter operates specifically on OSCORE Security Contexts, independently of how those contexts were established.

# Conventions and Definitions

{::boilerplate bcp14-tagged}

This document uses the terminology of {{RFC9528}} and {{ADDITIONAL-MESSAGES}}, including LAKE_KDF, LAKE_Exporter and LAKE_KeyUpdate. The corresponding functions in RFC 9528 are named EDHOC_KDF, EDHOC_Exporter and EDHOC_KeyUpdate. CBOR, CBOR Sequences, COSE and CDDL are specified in {{RFC8949}}, {{RFC8742}}, {{RFC9052}}, {{RFC9053}} and {{RFC8610}}.

The Initiator (I) and Responder (R) are the endpoints in the initial full LAKE exchange. These roles are preserved during LAKE-Rekey: the Initiator sends the odd-numbered request and the Responder sends the following even-numbered response, in accordance with {{Section 4.1 of ADDITIONAL-MESSAGES}}.

The terms current and new denote the keying material immediately before and after a given rekey exchange, respectively. Both messages of a rekey exchange are protected using the current PRK_exporter.

A LAKE session is the association between the Initiator and the Responder that results from a successful initial LAKE exchange, together with all keying material generations derived from it using LAKE-Rekey.

# Protocol {#protocol}

## Rekey Application Profile

LAKE-Rekey requires a successful initial LAKE exchange and support for additional LAKE messages. This section defines the application profile, in terms of {{ADDITIONAL-MESSAGES}}, for LAKE-Rekey.

For the methods defined in {{RFC9528}} and {{EDHOC-PSK}}, message_4 MUST be used. The Initiator MUST successfully process message_4 before initiating the first rekeying exchange.

For the AuthKEM method defined in {{AUTH-KEM}}, the Responder MUST send an additional message_6 after successfully processing message_5_KEM. The Initiator MUST successfully process message_6 before initiating the first rekeying exchange.

The endpoints establish whether LAKE-Rekey is enabled and select a single rekey variant using REKEY_EAD in message_2 and message_3, as specified in {{negotiation}}. The selected variant applies to all rekey exchanges in the LAKE session and MUST NOT be changed within it. Changing the variant requires a new full LAKE exchange.

LAKE-Rekey MUST use the AEAD and hash algorithms of the cipher suite selected during the initial LAKE exchange. For the DH-based variant, the ECDH curve is negotiated using REKEY_EAD in EAD_2 and EAD_3, as specified in {{rekey-proposal}} and {{rekey-variant}}.

## Enabling LAKE-Rekey {#negotiation}

The Responder indicates its willingness to use LAKE-Rekey by including REKEY_EAD in EAD_2, as specified in {{rekey-proposal}}. The Initiator indicates its acceptance by including REKEY_EAD in EAD_3, as specified in {{rekey-variant}}. The Initiator selects a variant that was proposed by the Responder, that it supports, and that is permitted by its local policy and the selected cipher suite, as specified in {{rekey-variant}}.

REKEY_EAD is non-critical during the initial LAKE exchange to allow endpoints that do not implement LAKE-Rekey to ignore the offer. If REKEY_EAD is absent from either EAD_2 or EAD_3, LAKE-Rekey is not enabled for the session.

{{fig-negotiation}} illustrates an example of LAKE-Rekey negotiation during the initial LAKE exchange. The Responder sends rekey_proposal = [2, 4, 1], offering both rekeying variants (2) and two DH algorithms, X25519 (4) and P-256 (1). The Initiator replies with rekey_variant = [1, 4], selecting the DH-based variant with X25519. The Responder also specifies a rekeying policy with an authentication lifetime of 24 hours (86400 seconds) and a rekeying lifetime of 1 hour (3600 seconds). After 24 hours, a new full LAKE exchange is required, regardless of rekeying.

~~~~~~~~~~~~~~~~~~~~~~~aasvg
Initiator                                            Responder
    |                     message_1                       |
    |---------------------------------------------------->|
    |     message_2: EAD_2(rekey_proposal{[2, 4, 1]})     |
    |<----------------------------------------------------|
    |       message_3: EAD_3(rekey_variant{[1, 4]})       |
    |---------------------------------------------------->|
    |    message_4: EAD_4(rekey_policy{[86400, 3600]})    |
    |<----------------------------------------------------|
    |                                                     |
    |        DH-based rekeying with X25519 enabled        |
    |                                                     |
~~~~~~~~~~~~~~~~~~~~~~~
{: #fig-negotiation title="Example of LAKE-Rekey negotiation for methods 0-3 and LAKE-PSK"}

## Message Flow {#message-flow}

A LAKE-Rekey exchange consists of two consecutive additional messages. The request contains REKEY_EAD carrying the Initiator's contribution to the new keying material, V_I. If the Responder accepts the request, the response contains REKEY_EAD carrying the Responder's contribution, V_R. Otherwise, the Responder omits REKEY_EAD from the response, and LAKE-Rekey is disabled for the session, as specified in {{rekey-response}}. Both messages are protected using the PRK_exporter derived from the same current PRK_out.

In the DH variant, V_I and V_R are fresh ephemeral public keys, G_X' and G_Y'. In the nonce variant, they are fresh nonces, N_I and N_R.

As an example, for methods with only four messages, if no other additional messages are used, the first rekey exchange consists of message_5 and message_6, the second of message_7 and message_8, and so on. For the method defined in {{AUTH-KEM}}, the first rekey exchange would consist of message_7 and message_8 if no other additional messages are used. The numbering rules and sender roles in {{ADDITIONAL-MESSAGES}} remain applicable.

The LAKE-Rekey profile does not introduce an independent message-numbering sequence. The EAD fields carried in additional messages may contain EAD items defined by different application profiles, allowing multiple profiles to coexist within the same LAKE session. Nevertheless, the two additional messages constituting a rekeying attempt MUST use consecutive messages, in accordance with the lock-step mechanism defined in {{ADDITIONAL-MESSAGES}}.

{{fig-rekey}} shows an example where the rekey begins with n=5.

~~~~~~~~~~~~~~~~~~~~~~~aasvg
Initiator                                           Responder
    |                                                    |
    |             Initial full LAKE exchange             |
    |               (including message_4)                |
    |<-------------------------------------------------->|
    |                                                    |
    |                 Application traffic                |
    |                                                    |
    |          AEAD(EAD_5 = rekey_request{ V_I })        |
    |--------------------------------------------------->|
    |                     message_5                      |
    |                                                    |
    |        Compose message_6 with current PRK_exporter |
    |                                LAKE_KeyUpdate:     |
    |                                 - new PRK_out      |
    |                                 - new PRK_exporter |
    |                                                    |
    |          AEAD(EAD_6 = rekey_response{ V_R })       |
    |<---------------------------------------------------|
    |                     message_6                      |
    |                                                    |
    | Process message_6 with current PRK_exporter        |
    | LAKE_KeyUpdate:                                    |
    |  - new PRK_out                                     |
    |  - new PRK_exporter                                |
    |                                                    |
    |                 Application traffic                |
    |                                                    |
~~~~~~~~~~~~~~~~~~~~~~~
{: #fig-rekey title="Example of LAKE-Rekey message flow with n=5 (methods 0-3 and LAKE-PSK)"}

{{fig-iterations}} illustrates how successive LAKE-Rekey exchanges are protected using the PRK_exporter resulting from the preceding key update for the case with n=5. PRK_exporter[0] results from the initial LAKE exchange, and each successful rekeying exchange produces the next generation of PRK_exporter.

~~~~~~~~~~~~~~~~~~~~~~~aasvg
    Additional messages       Root used for protection

     message_5, message_6     PRK_exporter[0]
               |
         LAKE_KeyUpdate
               |
               v
     message_7, message_8     PRK_exporter[1]
               |
         LAKE_KeyUpdate
               |
               v
     message_9, message_10    PRK_exporter[2]
               |
              ...
~~~~~~~~~~~~~~~~~~~~~~~
{: #fig-iterations title="Successive LAKE-Rekey exchanges"}

# Key Derivation {#key-derivation}

## Protection of Additional Messages

LAKE-Rekey uses the K_n and IV_n derivations of {{Section 4.3 of ADDITIONAL-MESSAGES}} without changing their labels, context encoding, output lengths or message format. That is, both additional messages required for rekeying (denoted here as message_n and message_(n+1)) are protected as specified in {{ADDITIONAL-MESSAGES}}, using the current PRK_exporter.

## Context for LAKE_KeyUpdate {#update-context}

The context defined to update keys uses transcript hashes which bind the content of the rekey exchange itself to the new PRK_out, with the DH variant additionally including the new shared secret.

~~~~~~~~~~~~~~~~~~~~~~~
TH_n = H(PLAINTEXT_n)
TH_(n+1) = H(TH_n, PLAINTEXT_(n+1))
~~~~~~~~~~~~~~~~~~~~~~~

- Where PLAINTEXT_n is a CBOR Sequence containing EAD_n, as defined in {{Section 4.2 of ADDITIONAL-MESSAGES}}, and PLAINTEXT_(n+1) is a CBOR Sequence containing EAD_(n+1). Note that neither PLAINTEXT_n nor PLAINTEXT_(n+1) can be empty in a successful rekeying exchange, as EAD_n and EAD_(n+1) are required to complete it.

The context for LAKE_KeyUpdate is:

* DH variant:

~~~~~~~~~~~~~~~~~~~~~~~
context = << TH_(n+1), G_X'Y' >>
~~~~~~~~~~~~~~~~~~~~~~~

* Nonce variant:

~~~~~~~~~~~~~~~~~~~~~~~
context = << TH_(n+1) >>
~~~~~~~~~~~~~~~~~~~~~~~

The context provided to LAKE_KeyUpdate consists of the corresponding encoded CBOR sequence.

## New PRK_out and PRK_exporter

For a successful rekeying exchange, each endpoint MUST invoke LAKE_KeyUpdate, defined in Appendix H of {{RFC9528}}, as specified in {{processing}}. If the rekey response does not contain REKEY_EAD, neither endpoint invokes LAKE_KeyUpdate. The current PRK_out is still that of the initial full LAKE exchange or the preceding successful local key update.

The new PRK_exporter is used for derivation of new application keying material and for protection of subsequent additional messages.

NOTE: The use of LAKE_KeyUpdate between rekeying exchanges requires changes to {{ADDITIONAL-MESSAGES}}.

# EAD Item for LAKE-Rekey {#rekey-ead}

This section specifies the EAD item and its associated processing for LAKE-Rekey, following {{Section 3.8 of RFC9528}}. The ead_value structures are defined using CDDL {{RFC8610}}.

This document defines a single EAD item, REKEY_EAD. TBD1 denotes the positive label to be assigned by IANA. Its ead_value is mandatory and depends on the message in which the item is transported. REKEY_EAD is non-critical during the initial LAKE exchange and critical during rekeying exchanges.

| Message | Label | ead_value | Contents of ead_value |
|:--------|:------|:----------|:----------------------|
| message_2 | TBD1 | rekey_proposal | CBOR array: offered variants and DH algorithm IDs (if DH is offered) |
| message_3 | TBD1 | rekey_variant | CBOR array: selected variant and DH algorithm ID (if DH is selected) |
| message_4 or message_6 | TBD1 | rekey_policy | CBOR array: [auth_lifetime, rekey_lifetime] |
| message_4 or message_6 | TBD1 | rekey_error | CBOR uint: 0 |
| message_n | -TBD1 | rekey_request | Raw byte string V_I (rekey request) |
| message_(n+1) | -TBD1 | rekey_response | Raw byte string V_R (rekey response) |
{: #tab-rekey-ead title="Summary of REKEY_EAD Labels and Values"}

The integers in rekey_proposal and rekey_variant are encoded using preferred CBOR serialization inside ead_value.

The absence of REKEY_EAD from a successfully authenticated rekey response indicates that LAKE-Rekey is disabled for the current LAKE session, as specified in {{rekey-response}}.

## rekey_proposal {#rekey-proposal}

The Responder indicates its support for LAKE-Rekey and the rekeying variants it is willing to use by including REKEY_EAD in EAD_2.

The EAD item REKEY_EAD for a rekeying proposal is:

* ead_label = TBD1
* ead_value = rekey_proposal, which is a byte string containing a CBOR-encoded array indicating the offered rekeying variants and, optionally, a list of supported DH algorithms:

~~~~~~~~~~~~~~~~~~~~~~~
rekey_proposal = bstr .cbor (
    [0] /
    [1, * dh_alg] /
    [2, * dh_alg]
)

dh_alg = int
~~~~~~~~~~~~~~~~~~~~~~~

The values are defined as follows:

~~~~~~~~~~~~~~~~~~~~~~~
| Value |  Proposed variant(s) |
|:------|:---------------------|
|   0   | Nonce-based rekeying |
|   1   | DH-based rekeying    |
|   2   | Both variants        |
~~~~~~~~~~~~~~~~~~~~~~~

The dh_alg values are integer identifiers from the "COSE Elliptic Curves" registry {{IANA-COSE-CURVES}} corresponding to curves suitable for ECDH key agreement (see {{Section 7.1 of RFC9053}}).

If the DH-based rekeying variant is offered and no dh_alg is explicitly included in rekey_proposal, the DH algorithm specified by the selected LAKE cipher suite is implicitly offered. If the selected cipher suite does not specify a DH algorithm (e.g. when AuthKEM is used), at least one dh_alg MUST be explicitly included in rekey_proposal.

If the Responder does not support LAKE-Rekey or does not wish to enable it for the LAKE session, REKEY_EAD is omitted from EAD_2.

## rekey_variant {#rekey-variant}

In response to rekey_proposal, the Initiator indicates its acceptance of LAKE-Rekey and selects one of the proposed rekeying variants.

The Initiator MUST ignore any offered dh_alg that is unknown, unsupported, unsuitable for ECDH key agreement, or not permitted. If no acceptable DH algorithm is offered, the Initiator MUST NOT select the DH-based rekeying variant.

The EAD item REKEY_EAD for the selected rekeying variant is:

* ead_label = TBD1
* ead_value = rekey_variant, which is a byte string containing a CBOR-encoded array indicating the selected rekeying variant and, optionally, the selected DH algorithm:

~~~~~~~~~~~~~~~~~~~~~~~
rekey_variant = bstr .cbor (
    [0] /
    [1, ? dh_alg]
)
~~~~~~~~~~~~~~~~~~~~~~~

The values are defined as follows:

~~~~~~~~~~~~~~~~~~~~~~~
| Value |   Selected variant   |
|:------|:---------------------|
|   0   | Nonce-based rekeying |
|   1   | DH-based rekeying    |
~~~~~~~~~~~~~~~~~~~~~~~

The Initiator MUST NOT select a variant that was not proposed by the Responder.

If rekey_variant is malformed or contains an invalid selection of the rekeying variant or DH algorithm, the Responder MUST indicate the negotiation failure using rekey_error as specified in {{rekey-error}}, provided that the initial LAKE exchange otherwise completes successfully. The LAKE session is not affected: only LAKE-Rekey is disabled.

If the Initiator does not support LAKE-Rekey or none of the proposed variants is acceptable, the Initiator omits REKEY_EAD from EAD_3. The Initiator MUST NOT include REKEY_EAD in EAD_3 if REKEY_EAD was not received in EAD_2.

The selected rekeying variant applies to all subsequent rekeying exchanges within the same LAKE session.

## rekey_policy {#rekey-policy}

The rekeying policy determines the extent to which an established LAKE session can be extended through successive rekeying exchanges without performing a new full authenticated key exchange. This policy is independent of the lifetime and key usage limits of the keying material exported through LAKE_Exporter.

Once the rekeying variant has been selected, the Responder MAY communicate its rekeying policy to the Initiator by including REKEY_EAD in EAD_4 or EAD_6, depending on the LAKE method.

The EAD item REKEY_EAD for the rekeying policy is:

* ead_label = TBD1
* ead_value = rekey_policy, which is a byte string containing a CBOR-encoded array:

~~~~~~~~~~~~~~~~~~~~~~~
rekey_policy = bstr .cbor [
    auth_lifetime : uint,
    rekey_lifetime : uint
]
~~~~~~~~~~~~~~~~~~~~~~~

where:

* auth_lifetime specifies the maximum lifetime, expressed in seconds, of the LAKE session established through the initial full LAKE exchange. This lifetime starts upon successful completion of the initial LAKE exchange and is not extended by subsequent rekeying exchanges.

* rekey_lifetime specifies the maximum lifetime, expressed in seconds, of each generation of LAKE keying material (PRK_out and PRK_exporter). This lifetime starts upon successful completion of the initial LAKE exchange and is restarted upon each successful rekeying exchange.

When auth_lifetime expires, a new full LAKE exchange is required before further rekeying. A rekeying exchange must be completed before rekey_lifetime expires to renew the current LAKE keying material; otherwise, a new full LAKE exchange is required.

The Initiator MAY perform a new full LAKE exchange before either limit is reached, according to its local policy.

If LAKE-Rekey is successfully negotiated and the Responder omits REKEY_EAD from EAD_4 or EAD_6, the default values of auth_lifetime and rekey_lifetime are TBD seconds and TBD seconds, respectively.

The same rekey_policy applies to all subsequent rekeying exchanges within the LAKE session.

The Responder MUST NOT include rekey_policy if no rekeying variant has been agreed upon.

## rekey_error {#rekey-error}

The Responder uses rekey_error in EAD_4 or EAD_6, depending on the LAKE method, to reject the negotiation of LAKE-Rekey during the initial LAKE exchange.

The EAD item REKEY_EAD for a rekeying error is:

* ead_label = TBD1
* ead_value = rekey_error, which is a byte string containing a CBOR-encoded unsigned integer:

~~~~~~~~~~~~~~~~~~~~~~~
rekey_error = bstr .cbor 0
~~~~~~~~~~~~~~~~~~~~~~~

rekey_error and rekey_policy are mutually exclusive.

Upon sending or successfully processing rekey_error, the corresponding endpoint MUST disable LAKE-Rekey for the current LAKE session. The initial LAKE exchange is not aborted solely as a consequence of rekey_error. A new full LAKE exchange is required to enable LAKE-Rekey again.

## rekey_request {#rekey-request}

The Initiator starts a rekeying exchange by including REKEY_EAD in EAD_n of an additional LAKE message_n, as specified in {{ADDITIONAL-MESSAGES}}.

The EAD item REKEY_EAD for a rekeying request is:

* ead_label = -TBD1
* ead_value = rekey_request, which is a byte string:

~~~~~~~~~~~~~~~~~~~~~~~
rekey_request = G_X' / N_I

G_X' = bstr
N_I  = bstr
~~~~~~~~~~~~~~~~~~~~~~~

where:

* G_X' represents the Initiator's ephemeral public key, taken from a fresh key pair generated using the Diffie-Hellman algorithm selected in rekey_variant, independently of the key pair of G_X in message_1, and encoded using the compact representation specified in {{Section 3.7 of RFC9528}}.
* N_I is a freshly generated nonce of the Initiator.

The content of rekey_request is determined by the previously selected rekeying variant.

Upon successful processing of rekey_request, the Responder MUST send message_(n+1), with or without REKEY_EAD, as specified in {{rekey-response}}.

## rekey_response {#rekey-response}

If the Responder accepts rekey_request, it includes REKEY_EAD in EAD_(n+1). If the Responder rejects a valid rekey_request or does not permit further rekeying exchanges, it MUST send message_(n+1) without REKEY_EAD. Upon sending or successfully authenticating and processing such a response, the corresponding endpoint MUST disable LAKE-Rekey for the current LAKE session. Neither endpoint invokes LAKE_KeyUpdate, and the current keying material is retained subject to the applicable lifetime limits. A new full LAKE exchange is required to enable LAKE-Rekey again.

The EAD item REKEY_EAD for a rekeying response is:

* ead_label = -TBD1
* ead_value = rekey_response, which is a byte string:

~~~~~~~~~~~~~~~~~~~~~~~
rekey_response = G_Y' / N_R

G_Y' = bstr
N_R  = bstr
~~~~~~~~~~~~~~~~~~~~~~~

where:

* G_Y' represents the Responder's ephemeral public key, taken from a fresh key pair generated using the Diffie-Hellman algorithm selected in rekey_variant, independently of the key pair of G_Y in message_2, and encoded using the compact representation specified in {{Section 3.7 of RFC9528}}.
* N_R is a freshly generated nonce of the Responder.

The content of rekey_response is determined by the previously selected rekeying variant.

## Common Processing Rules

{{tab-processing}} summarizes the criticality of REKEY_EAD and its processing in each message.

| Message | REKEY_EAD content | Criticality | Condition | Action |
|:--------|:------------------|:------------|:----------|:-------|
| message_2 | rekey_proposal | Non-critical | Absent or not recognized | LAKE-Rekey not enabled |
| message_3 | rekey_variant | Non-critical | Absent | LAKE-Rekey not enabled |
| message_3 | rekey_variant | Non-critical | Malformed or invalid selection | Responder sends rekey_error; LAKE exchange continues |
| message_4 or message_6 | rekey_policy | Non-critical | Present | Policy applies to the session |
| message_4 or message_6 | rekey_policy | Non-critical | Absent | Default values apply |
| message_4 or message_6 | rekey_error | Non-critical | Sent or processed | LAKE-Rekey disabled; LAKE exchange continues |
| message_n | rekey_request | Critical | Valid | Responder composes message_(n+1) |
| message_n | rekey_request | Critical | Absent, malformed, non-critical or incompatible variant | LAKE error; abort session |
| message_(n+1) | rekey_response | Critical | Valid | LAKE_KeyUpdate on both endpoints |
| message_(n+1) | rekey_response | Critical | Absent from an authenticated response | LAKE-Rekey disabled; LAKE exchange continues |
| message_(n+1) | rekey_response | Critical | Malformed, non-critical or incompatible variant | LAKE error; abort session |
{: #tab-processing title="Processing of REKEY_EAD"}

REKEY_EAD MUST NOT appear more than once in the same message. A message containing more than one REKEY_EAD MUST be treated as malformed. REKEY_EAD MUST NOT be used to initiate a rekeying exchange unless LAKE-Rekey was enabled during the initial LAKE exchange and has not subsequently been disabled.

# Message Composition and Processing {#processing}

LAKE-Rekey does not define new LAKE messages. The generic format, COSE_Encrypt0 composition, AEAD processing and EAD encoding of {{ADDITIONAL-MESSAGES}} are used. This section specifies only the rekey-specific processing.

## Initiator Composition of the Rekey Request

The Initiator MUST:

1. Take n as the next additional message number, according to the application profile and the numbering rules of {{ADDITIONAL-MESSAGES}}.
2. For the DH variant, generate a fresh ephemeral key pair and encode the public key G_X' as V_I. For the nonce variant, generate a fresh N_I and use it as V_I.
3. Construct the REKEY_EAD item with ead_label = -TBD1 and ead_value = rekey_request, where rekey_request contains V_I, and include it in EAD_n.
4. Compose message_n according to {{Section 4.4 of ADDITIONAL-MESSAGES}}, using the current PRK_exporter for the derivation of K_n and IV_n.

## Responder Processing of the Rekey Request

The Responder MUST:

1. Process and authenticate message_n according to {{Section 4.5 of ADDITIONAL-MESSAGES}}, using the current PRK_exporter and the expected message number n.
2. Verify the presence, criticality and validity of REKEY_EAD, as specified in {{rekey-ead}}.
3. Validate V_I according to the selected variant. In the DH-based variant, the requirements for generating, validating, and processing ephemeral public keys specified in {{Section 9.2 of RFC9528}} apply.

## Responder Composition of the Rekey Response

After successfully authenticating and processing message_n and validating rekey_request, if the Responder rejects the request or does not permit further rekeying exchanges, it MUST compose and send message_(n+1) without REKEY_EAD, using the current PRK_exporter as specified in {{Section 4.4 of ADDITIONAL-MESSAGES}}. The Responder MUST NOT invoke LAKE_KeyUpdate, MUST disable LAKE-Rekey for the current LAKE session, and MUST NOT proceed with the following steps.

Otherwise, the Responder MUST:

1. For the DH variant, generate a fresh ephemeral key pair, encode G_Y' as V_R and compute the shared secret G_X'Y' using its ephemeral private key and the received public key. Apply the validity checks required by the selected algorithm, including rejection of an invalid shared secret. For the nonce variant, generate a fresh N_R and use it as V_R.
2. Construct the REKEY_EAD item with ead_label = -TBD1 and ead_value = rekey_response, where rekey_response contains V_R, and include it in EAD_(n+1).
3. Compose message_(n+1) according to {{Section 4.4 of ADDITIONAL-MESSAGES}}, using the current PRK_exporter for the derivation of K_(n+1) and IV_(n+1).
4. Form the key update context specified in {{update-context}} and invoke LAKE_KeyUpdate as specified in {{key-derivation}}.
5. Send the already composed message_(n+1). The response MUST NOT be protected using the new keying material.

## Initiator Processing of the Rekey Response

The Initiator MUST:

1. Process and authenticate message_(n+1) according to {{Section 4.5 of ADDITIONAL-MESSAGES}}, using the current PRK_exporter and the expected response message number.
2. If REKEY_EAD is absent from the successfully authenticated and processed response, disable LAKE-Rekey for the current LAKE session without invoking LAKE_KeyUpdate, and skip the remaining steps.
3. Verify the criticality and validity of REKEY_EAD, as specified in {{rekey-ead}}.
4. Validate V_R. For the DH variant, compute G_X'Y' using the Initiator's ephemeral private key and the received public key, applying the checks required by the selected algorithm.
5. Form the key update context specified in {{update-context}} from the two authenticated plaintexts and invoke LAKE_KeyUpdate as specified in {{key-derivation}}.

# Termination and State Management {#state-management}

Error handling and session abortion follow {{Sections 4.5 and 4.7 of ADDITIONAL-MESSAGES}}. If the Initiator fails to receive message_(n+1) after exhausting the retransmission procedure, it MUST abort the LAKE session. Upon abortion, keying material is discarded and applications are notified as specified in {{Section 4.7 of ADDITIONAL-MESSAGES}}. A new full LAKE exchange is required before another LAKE-Rekey exchange can take place.

Retransmission and deduplication follow {{Section 4.8 of ADDITIONAL-MESSAGES}}. Retransmissions MUST NOT result in additional invocations of LAKE_KeyUpdate or in protection of different plaintexts with the same K_n and IV_n. The Responder MUST retransmit the previously composed message_(n+1), whether it carries a rekey_response or is a rejection, when required by the retransmission and deduplication procedures, even after invoking LAKE_KeyUpdate or disabling LAKE-Rekey. The Responder retains the previous PRK_exporter until it successfully processes a message protected with the new keying material, so that it can process a retransmitted message_n.

<!-- The synchronization and retirement of keying material across a key update, including retransmissions after a root change and the handling of lost responses, delayed duplicates and unauthenticated errors, remain open issues; see {{additional-messages-changes}}.-->

# Security Considerations {#security}

The security considerations of {{RFC9528}} and {{ADDITIONAL-MESSAGES}} apply, subject to the extensions and open issues described in this document.

## Rekey Mode Selection

The offer and selection carried in EAD_2 and EAD_3 are cryptographically protected by the initial LAKE exchange upon successful authentication. An active attacker cannot modify these values in a successfully authenticated exchange without detection, assuming the security of the underlying LAKE exchange.

## Forward Secrecy and Key Compromise

Both variants evolve the PRK_out through a one-way key derivation function. Subject to secure removal of obsolete keying material, compromise of a later root does not directly reveal earlier roots.

The DH variant incorporates a freshly established shared secret. Against an attacker that learns the preceding PRK_out but does not learn the fresh DH shared secret or either ephemeral private key, the DH contribution can protect the new PRK_out from derivation, assuming the security of the DH algorithm and the KDF construction.

LAKE-Rekey does not guarantee recovery from active compromise of the current PRK_out, since an adversary able to forge the additional messages could impersonate an endpoint.

In the nonce variant, compromise of the current PRK_out allows an adversary to derive the message protection keys, decrypt the exchanged nonces from recorded messages, and compute the new PRK_out. Since the variant is fixed per session, applications requiring Perfect Forward Secrecy (PFS) SHOULD ensure that the DH-based variant is offered and selected.

## Nonces

In the nonce variant, the endpoints MUST generate fresh nonces using a cryptographically secure random number generator. Nonces SHOULD be at least 8 bytes long, subject to the collision probability and freshness requirements.

## Key Confirmation {#key-confirmation}

The two-message exchange specified here does not itself provide explicit key confirmation of the newly derived PRK_out in either direction, since both messages are protected using the current PRK_exporter.

An authenticated message protected using keys derived from the new PRK_out can confirm that the sender has successfully derived the new keying material. This confirmation can be provided by a subsequent LAKE-Rekey message or by application traffic protected with the new keys. The requirements for key confirmation, including when it is needed before activating or retiring keying material, are left for further specification.

## Privacy Considerations

Rekey contributions are protected within EAD fields. Timing, message sizes, message counts and any exposed connection identifiers may nevertheless allow traffic analysis or correlation across rekey exchanges. Applications with stringent privacy requirements may periodically establish a new LAKE association with fresh identifiers.

## Post-Quantum Considerations {#post-quantum}

In the original EDHOC-Rekey mechanism {{EDHOC-REKEY}}, the ephemeral DH public keys were transmitted in the clear. In the mechanism specified here, the DH public keys and nonces are carried within encrypted REKEY_EAD items. A passive adversary therefore cannot directly obtain the DH public keys needed to apply Shor's algorithm.

If the initial LAKE exchange establishes keying material with post-quantum confidentiality and the symmetric algorithms remain secure, both rekeying variants may preserve that confidentiality without a new post-quantum key exchange. See {{Section 9.4 of RFC9528}} for considerations regarding symmetric cryptography.

# IANA Considerations

IANA is requested to allocate a new entry in the EDHOC External Authorization Data registry (or its corresponding LAKE registry name at the time of publication):

~~~~~~~~~~~~~~~~~~~~~~~
| Label (absolute value) |       Description      |   Reference   |
|:-----------------------|:-----------------------|:--------------|
|         TBD1           | LAKE-Rekey (REKEY_EAD) | This document |
~~~~~~~~~~~~~~~~~~~~~~~

The positive label is used in EAD_2, EAD_3, and EAD_4 or EAD_6 and its negative value is used for critical REKEY_EAD items in rekey exchanges. No new exporter labels are requested. LAKE-Rekey uses the exporter labels for message_n defined in {{ADDITIONAL-MESSAGES}} and the existing LAKE_KeyUpdate function.

--- back

# Rekeying LAKE when Used to Generate OSCORE Security Contexts

When LAKE is used to establish OSCORE Security Contexts, a successful LAKE-Rekey exchange derives a new PRK_exporter. The new OSCORE Master Secret and Master Salt are obtained using the exporter as specified in {{Appendix A.1 of RFC9528}}, with the new PRK_out.

The Sender ID, Recipient ID and ID Context (if present) can remain unchanged when the new keying material is used, as in the key update approach of {{KUDOS}}. This does not imply reuse of the old OSCORE sender sequence number or replay window with the new context; OSCORE Security Context initialization and security requirements apply.

When OSCORE Security Contexts are established without LAKE, OSCORE-KUDOS {{KUDOS}} can be used to update them. When OSCORE Security Contexts are established using LAKE with LAKE-Rekey enabled, either LAKE-Rekey or OSCORE-KUDOS can be used to refresh the OSCORE keying material. A comparison between the original EDHOC-Rekey mechanism and OSCORE-KUDOS is presented in {{EDHOC-REKEY}}.

In scenarios where LAKE is used for key establishment and OSCORE-KUDOS is not applicable, such as when LAKE is used as a KMP in IEEE 802.15.9 {{IEEE802.15.9a}}, LAKE-Rekey provides a mechanism for refreshing the underlying LAKE keying material without performing a new full LAKE exchange.

# Test Vectors

TODO: Generate DH and nonce variant test vectors.

# Acknowledgments

TODO acknowledge.
