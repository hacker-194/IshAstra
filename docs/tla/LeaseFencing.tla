--------------------------- MODULE LeaseFencing ---------------------------
(*
 * Bounded TLA+ model of the Phase 2 worker lease + capability token + egress
 * gateway safety design.
 *
 * What it models:
 *   - a single worker lease with a fencing epoch (Acquire when expired)
 *   - a job that is queued, claimed, reclaimed after failover, and completed
 *   - capability tokens bound to worker, job, lease epoch, host, port and expiry
 *   - an egress gateway request check that must match the token and current lease
 *
 * What it does NOT model:
 *   - real clocks, etcd/Patroni consensus, queue SQL or network failures
 *   - token signing/keys, revocation lists, redirects, adapters or HTTP details
 *   - liveness (there is no fairness/progress property here; this is safety only)
 *
 * Invariants (checked by LeaseFencing.cfg):
 *   TypeOK
 *   GatewayOnlyCurrentLease      allowed request => current holder/epoch/target/expiry
 *   CompletionOnlyCurrentLease   accepted completion => current holder/epoch/lease
 *   NoDuplicateCompletion        at most one completion for the single modeled job
 *   TokenEpochNotAhead           a stored token never has an epoch ahead of the lease
 *   DoneImpliesCompletion        done status always has completion count 1
 *)

EXTENDS Naturals, Sequences, TLC

Workers == {"w1", "w2"}
Hosts == {"a.example", "b.example"}
Ports == {443, 8443}
AllowedHosts == {"a.example"}
AllowedPorts == {443}

None == "none"
MaxTime == 4
MaxEpoch == 2
LeaseTTL == 2
TokenTTL == 1

Time == 0..MaxTime
Epoch == 0..MaxEpoch

VARIABLES
    time,             \* bounded model time
    lease,            \* [holder, epoch, expires]
    job,              \* [status, epoch, attempts]
    tokens,           \* Workers -> token record or NoToken
    gateway,          \* most recent gateway request result
    lastCompletion,   \* most recent completion attempt result
    completionCount   \* 0 or 1 for the single modeled job

vars == <<time, lease, job, tokens, gateway, lastCompletion, completionCount>>

\* Token records. There is one modeled job ("j1"); tokens still carry its id.
NoToken == [worker |-> "", job |-> "", epoch |-> 0, host |-> "", port |-> 0, expires |-> 0]

TokenValues ==
    { [worker |-> w, job |-> "j1", epoch |-> e, host |-> h, port |-> p, expires |-> x] :
        w \in Workers, e \in Epoch, h \in Hosts, p \in Ports, x \in Time }

TokenState == {NoToken} \cup TokenValues

NoGateway ==
    [attempted |-> FALSE, allowed |-> FALSE, worker |-> "none",
     tokenEpoch |-> 0, currentEpoch |-> 0, currentHolder |-> "none",
     reqHost |-> "none", tokenHost |-> "none", reqPort |-> 0, tokenPort |-> 0,
     time |-> 0, tokenExpires |-> 0, leaseExpires |-> 0]

NoCompletion ==
    [attempted |-> FALSE, allowed |-> FALSE, worker |-> "none",
     jobEpoch |-> 0, currentEpoch |-> 0, currentHolder |-> "none",
     time |-> 0, leaseExpires |-> 0]

Init ==
    /\ time = 0
    /\ lease = [holder |-> None, epoch |-> 0, expires |-> 0]
    /\ job = [status |-> "queued", epoch |-> 0, attempts |-> 0]
    /\ tokens = [w \in Workers |-> NoToken]
    /\ gateway = NoGateway
    /\ lastCompletion = NoCompletion
    /\ completionCount = 0

\* Time advances. No lease or token is extended by this model.
Tick ==
    /\ time < MaxTime
    /\ time' = time + 1
    /\ UNCHANGED <<lease, job, tokens, gateway, lastCompletion, completionCount>>

\* Acquire a new lease only when none is held or the old lease has expired.
Acquire(w) ==
    /\ lease.epoch < MaxEpoch
    /\ time + LeaseTTL <= MaxTime
    /\ (lease.holder = None \/ time > lease.expires)
    /\ lease' = [holder |-> w, epoch |-> lease.epoch + 1, expires |-> time + LeaseTTL]
    /\ UNCHANGED <<time, job, tokens, gateway, lastCompletion, completionCount>>

\* The current lease holder claims a queued job.
Claim(w) ==
    /\ lease.holder = w
    /\ time <= lease.expires
    /\ job.status = "queued"
    /\ job' = [status |-> "running", epoch |-> lease.epoch, attempts |-> job.attempts + 1]
    /\ UNCHANGED <<time, lease, tokens, gateway, lastCompletion, completionCount>>

\* After failover, the new current lease holder reclaims a running job from an
\* older epoch. The job never disappears.
Reclaim(w) ==
    /\ lease.holder = w
    /\ time <= lease.expires
    /\ job.status = "running"
    /\ job.epoch < lease.epoch
    /\ job' = [status |-> "running", epoch |-> lease.epoch, attempts |-> job.attempts + 1]
    /\ UNCHANGED <<time, lease, tokens, gateway, lastCompletion, completionCount>>

\* The current holder issues a capability token for the running job at this epoch.
IssueToken(w, host, port) ==
    /\ lease.holder = w
    /\ time <= lease.expires
    /\ job.status = "running"
    /\ job.epoch = lease.epoch
    /\ time + TokenTTL <= MaxTime
    /\ tokens' = [tokens EXCEPT ![w] =
         [worker |-> w, job |-> "j1", epoch |-> lease.epoch,
          host |-> host, port |-> port, expires |-> time + TokenTTL]]
    /\ UNCHANGED <<time, lease, job, gateway, lastCompletion, completionCount>>

\* Gateway check: a request may be allowed only when the stored token is bound
\* to the current lease holder/epoch, unexpired, and to the requested target.
GatewayRequest(w, host, port) ==
    LET tok == tokens[w]
        allowed ==
            /\ tok # NoToken
            /\ lease.holder = w
            /\ tok.worker = w
            /\ tok.epoch = lease.epoch
            /\ time <= tok.expires
            /\ time <= lease.expires
            /\ host = tok.host
            /\ port = tok.port
            /\ host \in AllowedHosts
            /\ port \in AllowedPorts
    IN /\ gateway' =
          [attempted |-> TRUE, allowed |-> allowed, worker |-> w,
           tokenEpoch |-> tok.epoch, currentEpoch |-> lease.epoch,
           currentHolder |-> (IF lease.holder = None THEN "none" ELSE lease.holder),
           reqHost |-> host, tokenHost |-> tok.host, reqPort |-> port, tokenPort |-> tok.port,
           time |-> time, tokenExpires |-> tok.expires, leaseExpires |-> lease.expires]
       /\ UNCHANGED <<time, lease, job, tokens, lastCompletion, completionCount>>

\* Completion check: only the current lease holder at the job's epoch can
\* complete it while the lease is valid. A stale/old-epoch attempt is recorded
\* as denied and changes no job state.
TryComplete(w) ==
    LET allowed ==
            /\ lease.holder = w
            /\ time <= lease.expires
            /\ job.status = "running"
            /\ job.epoch = lease.epoch
    IN /\ lastCompletion' =
          [attempted |-> TRUE, allowed |-> allowed, worker |-> w,
           jobEpoch |-> job.epoch, currentEpoch |-> lease.epoch,
           currentHolder |-> (IF lease.holder = None THEN "none" ELSE lease.holder),
           time |-> time, leaseExpires |-> lease.expires]
       /\ job' = IF allowed
                 THEN [status |-> "done", epoch |-> job.epoch, attempts |-> job.attempts]
                 ELSE job
       /\ completionCount' = IF allowed THEN completionCount + 1 ELSE completionCount
       /\ UNCHANGED <<time, lease, tokens, gateway>>

Next ==
    \/ Tick
    \/ \E w \in Workers: Acquire(w)
    \/ \E w \in Workers: Claim(w)
    \/ \E w \in Workers: Reclaim(w)
    \/ \E w \in Workers, h \in Hosts, p \in Ports: IssueToken(w, h, p)
    \/ \E w \in Workers, h \in Hosts, p \in Ports: GatewayRequest(w, h, p)
    \/ \E w \in Workers: TryComplete(w)

Spec == Init /\ [][Next]_vars

(***************************************************************************)
(* Invariants                                                              *)
(***************************************************************************)

TypeOK ==
    /\ time \in Time
    /\ lease.holder \in Workers \cup {None}
    /\ lease.epoch \in Epoch
    /\ lease.expires \in Time
    /\ job.status \in {"queued", "running", "done"}
    /\ job.epoch \in Epoch
    /\ job.attempts \in 0..4
    /\ completionCount \in 0..1
    /\ \A w \in Workers: tokens[w] \in TokenState

GatewayOnlyCurrentLease ==
    gateway.attempted /\ gateway.allowed =>
        /\ gateway.worker = gateway.currentHolder
        /\ gateway.tokenEpoch = gateway.currentEpoch
        /\ gateway.reqHost = gateway.tokenHost
        /\ gateway.reqPort = gateway.tokenPort
        /\ gateway.reqHost \in AllowedHosts
        /\ gateway.reqPort \in AllowedPorts
        /\ gateway.time <= gateway.tokenExpires
        /\ gateway.time <= gateway.leaseExpires

CompletionOnlyCurrentLease ==
    lastCompletion.attempted /\ lastCompletion.allowed =>
        /\ lastCompletion.worker = lastCompletion.currentHolder
        /\ lastCompletion.jobEpoch = lastCompletion.currentEpoch
        /\ lastCompletion.time <= lastCompletion.leaseExpires

NoDuplicateCompletion == completionCount <= 1

TokenEpochNotAhead ==
    \A w \in Workers:
        tokens[w] # NoToken => tokens[w].epoch <= lease.epoch

DoneImpliesCompletion ==
    job.status = "done" => completionCount = 1

=============================================================================
