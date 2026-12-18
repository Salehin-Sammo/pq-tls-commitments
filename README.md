# Enforcing Post-Quantum Authentication Commitments across TLS 1.3 Connections

Research code and verification data, version 1.0.0. Nazmus Salehin Sammo, Sariya Akhter Lura and Raza Nowrozy.

The article studies a client that records a post-quantum authentication commitment and later decides whether to accept a full or resumed TLS connection. The records distinguish compliance with the client's stored policy from agreement on the server identity and session key.

## Citation and download

Nazmus Salehin Sammo, Sariya Akhter Lura and Raza Nowrozy (2026). *Enforcing Post-Quantum Authentication Commitments across TLS 1.3 Connections*. Research code and verification data, version 1.0.0. [GitHub release](https://github.com/Salehin-Sammo/pq-tls-commitments/releases/tag/v1.0.0).

Download [the evidence ZIP](https://github.com/Salehin-Sammo/pq-tls-commitments/releases/download/v1.0.0/CSI_research_artefacts_v1.0.0.zip) and extract it to an empty directory. The release also provides a SHA-256 checksum for the ZIP.

## Checking the evidence

Run `python3 verify_archive.py` from the extracted directory with Python 3.10 or later. This offline check uses the standard library. It verifies file checksums, checks the input digests, reconciles the three supplementary tables with the recorded results and checks the two endpoint proof summaries and the four recorded OpenSSL outcomes. It reads the retained results without invoking any prover.

For the unbounded endpoint proof, see [endpoint/README.txt](endpoint/README.txt). It gives the two commands used for the full theory. The classical signing-key disclosure control is selected with `NO_CRQC`. The direct-delivery witnesses in Table S3 have a different network assumption from the universal results. The nine universal lemmas in each confirmation run use the public network.

## Locating a result

| Article | Records |
|---|---|
| §3 and Tables 3–4 | In [run-index.csv](run-index.csv), filter by credential, format-control, roles, installed-root and the two route queries in lifecycle-and-routes. ProVerif examples are under credential, with pv-regression in the Case field. |
| §4.1 and Table 6 | bounded-endpoints and [Table S2](tables/Supplementary_Table_S2.csv) |
| §§4.2–4.3 | nonce-bound, nonce-witness and bounded-sweep. The separate policy-fact encoding and its sweep summary are under controls/reencode. Read the selected lemma for each configuration. |
| §4.4 and Tables 8–9 | identity-baseline, identity-single and identity-combined, with the 128 principal verdicts in [Table S1](tables/Supplementary_Table_S1.csv). The 588 records include helper and reachability checks. |
| §4.4 ordering | identity-baseline-032 contains the 48-step send-order result. strict-followup-001 records the 38-step fixed-endpoint witness. strict-followup-002, strict-followup-003 and lifecycle-and-routes-001 are the three follow-up timeouts. |
| §4.5 and Table 10 | [Endpoint run records](endpoint/runs.json) and [Table S3](tables/Supplementary_Table_S3.csv) |
| §4.8 and Table 11 | psk-provenance and psk-order |
| §5 and Table 12 | [Audit summaries](audit) and credential runs with audit or followup in the Case field. Use the reconciled summary for the two longer chain-validation searches. |
| §6 and Table 13 | [Source identifiers](openssl/stack-sources.json) give upstream source URLs, immutable commits, SHA-256 digests and inspected lines. Retrieve the pinned upstream files to inspect the source. |
| §§6.2–6.3 | [OpenSSL controls](openssl/controls) |
| §6.4 and Table 14 | [Tested source](openssl/ticket-origin/psk_policy.c), [run manifest](openssl/ticket-origin/manifest.json) and [recorded output](openssl/ticket-origin/run.stdout.log) |

## Reproducing individual formal checks

The main index in [runs.json](runs.json) contains 830 invocations, including controls, retries and unsuccessful searches. The endpoint proof has its own index of 33 invocations. Count the rows in each article table according to its caption. A proof invocation can cover multiple lemmas. An inconclusive attempt may have a later completed run.

Each main record identifies the case, flags, tool checksum, time budget, result and available log files. The corresponding input is stored under its SHA-256 digest in [inputs](inputs). Several invocations use the same input with different flags. The recorded arguments use relative paths from the repository root. The summary omits machine-specific trace export destinations. The derivation-check option from the witness wrapper is expanded in the arguments. Published logs replace local machine paths with file names. The theorem inputs retain their recorded bytes.

Use Tamarin 1.12.0 with Maude 3.5.1 or ProVerif 2.05 as indicated by the first argument. Select a record and run the arguments from the archive root, one invocation at a time. A timeout is inconclusive. For an existential query a verified verdict denotes a witness. For an all-traces query it denotes a proof in that symbolic model. The proof-search step count can vary with the prover and heuristic. Source comments from earlier stages of the research may describe preliminary interpretations. The manuscript gives the scope of the reported claims.

## OpenSSL laboratory records

The ticket test uses OpenSSL 3.6.3 and in-memory transport. Its two setup handshakes create a classical-origin ticket and then record a PQ commitment. The ticket used in the first probe was saved before the PQ handshake. A later development variant that requests an additional ticket is outside the reported sequence.

The ticket test includes the same in-memory support source as the ICETE 2027 paper *Persistent Post-Quantum TLS Commitments across Failed and Overlapping Handshakes* by Nazmus Salehin Sammo, Sariya Akhter Lura, Raza Nowrozy and Savitri Bevinakoppa, accepted with minor modifications. The conference evidence is described in the [companion project](https://github.com/Sariya9/pq-commitment-lifecycle-artifact). The journal evaluates four additional ticket-origin probes.

The input manifest records the digests of the original laboratory fixtures. Generate fresh local fixtures using the classical and ML-DSA-65 templates in the ticket-origin fixtures directory. The two manifests describe independent temporary directories. Each uses the server extensions recorded in its own manifest. Use the classical and PQ test certificate chains with a combined public trust store. Local OpenSSL paths in the manifests describe the build environment. New fixture hashes will differ. The original private keys, session files and transport captures are excluded. The source study links to third-party files at their respective projects.

The observations apply to the local test application, the configured OpenSSL contexts and the stated symbolic models. They do not establish a vulnerability in a deployed TLS client.

