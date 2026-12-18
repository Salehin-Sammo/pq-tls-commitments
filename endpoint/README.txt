Endpoint-specific authentication commitments in TLS 1.3
Supplementary proof record

The main input is inputs/endpoint_policy.spthy. Use Tamarin 1.12.0 and Maude
3.5.1. The two complete runs below check all nine universal lemmas per setting.
Run them one at a time from this directory.

tamarin-prover --prove --heuristic=S inputs/endpoint_policy.spthy +RTS -N2 -M6G -RTS
tamarin-prover -D=NO_CRQC --prove --heuristic=S inputs/endpoint_policy.spthy +RTS -N2 -M6G -RTS

Confirmation_01 and Confirmation_02 are the corresponding complete logs.
Each contains six supporting lemmas, endpoint_binding, endpoint_agreement and
endpoint_coverage. Check the summary at the end of each log. Both sets have
nine verified universal statements and no unproved helper. Proof step counts
depend on the heuristic and build.

The key is the client, the authenticated server identity and the local pair
(port, transport tag). The tag distinguishes cache namespaces. The server
response agrees on identity and session key. No proof of a server-attested
port, the DTLS record protocol or a concrete TLS library is claimed.
The cache restriction models an atomic history with no expiry. Client updates
take effect after verification of server Finished. The policy checks the
class of the origin when resuming, and tickets are local to the endpoint.

Supplementary Table S3 maps a run ID to its input, SHA-256 digest, network
model, query and outcome. runs.json gives portable command arguments, tool
digests, time budgets and run status. Logs use relative input paths. All
reported invocations are preserved, including the initial timeouts. For
a selected query, only the requested result is counted. Unselected lemmas
may be printed as incomplete by Tamarin. Results for the same universal
query in sequential and whole-theory checks are confirmations, not additional
independent theorems. The first six sequential runs per setting enable reuse
only after the corresponding helper has verified in that setting.

Positive observations
The active_full and active_resume goals require a prior commitment at the
same endpoint and no intervening local clear. The public_full file keeps
the public rules and restrictions intact and removes auxiliary lemmas for
proof search. The renewal witness also requires a later recording.

The two recovery queries time out in public_renewal_recovery.spthy. In
delivery_recovery.spthy each send provides a linear Delivered fact consumed
by a matching receive. Only the secret-keys configuration is used for these
witnesses. The ordinary public network can deliver any such sent term
unchanged. Replacing each direct delivery by that public communication
preserves the role actions and cache history. This is a manual inclusion
argument for existence. Neither universal theorem uses the restricted
delivery semantics. Recovery after a withdrawal is witnessed, not required
on every run. There is no ticket-renewal chain or expiry model.
