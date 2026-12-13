// Purpose: Reusable `geo_search::Adapter` protocol harness backed by `geo_contracts::session::SessionGuard`
//          for deterministic, fenced, conformance-checked exploration over real `GeometerDb` scenarios.
// Architectural layer: Standalone verification workspace (`explore-tests/`).

use std::collections::BTreeMap;

use geo_contracts::session::{Effect, SessionGuard};
use geo_contracts::{
    Access, Alternative, Canon, Command, CommandStatus, Decision, Envelope, ExecutionContext,
    Footprint, FootprintScope, Id, Observation, OperationRef, Phase, Value, PROTOCOL,
};
use geo_search::Adapter;

/// Helper to construct a validated contract [`Id`].
pub fn cid(s: &str) -> Id {
    Id::new(s).unwrap_or_else(|e| panic!("invalid contract Id '{s}': {e}"))
}

/// Helper to construct an exact-key [`Footprint`] in namespace `ns`.
pub fn fp_exact(ns: &str, access: Access, key: &str) -> Footprint {
    Footprint {
        ns: ns.to_string(),
        access,
        scope: FootprintScope::Exact {
            keys: vec![vec![Value::str(key)]],
        },
    }
}

/// Observation event produced by executing a single permitted scenario step.
#[derive(Debug, Clone)]
pub struct StepObservation {
    pub op: OperationRef,
    pub actor: Option<Id>,
    pub phase: Phase,
    pub footprints: Vec<Footprint>,
    pub values: BTreeMap<String, Value>,
}

/// Outcome of executing a permitted alternative inside a [`Scenario`].
#[derive(Debug, Clone)]
pub struct StepOutcome {
    pub phase: Phase,
    pub accesses: Vec<Footprint>,
    pub detail: Option<String>,
    pub observations: Vec<StepObservation>,
}

/// Trait implemented by concrete `GeometerDb` concurrency/fault scenarios driven by [`ScenarioAdapter`].
pub trait Scenario {
    /// Source identifier stamped onto emitted observations.
    fn adapter_source(&self) -> &'static str;

    /// Verified reset for trial `generation`: MUST construct a fresh isolated `GeometerDb`,
    /// fresh cryptographic keys, and clean scenario state.
    fn reset(&mut self, generation: u64) -> Result<(), String>;

    /// Deterministic list of currently eligible alternatives (with actors, footprints, `enabled_by`,
    /// and any fault/data choices). Returning an empty Vec ends the trial cleanly.
    fn eligible(&self) -> Vec<Alternative>;

    /// Execute the permitted alternative `choice` against the live `GeometerDb` and return its
    /// terminal phase, actual observed accesses (must be covered by offered footprints), and
    /// any domain observations for invariant checking.
    fn step(&mut self, choice: &Id) -> StepOutcome;

    /// Optional trigger label for the next offered decision.
    fn trigger(&self) -> String {
        "scheduler".to_string()
    }
}

/// Protocol-conformant [`geo_search::Adapter`] wrapping any [`Scenario`].
pub struct ScenarioAdapter<S: Scenario> {
    pub scenario: S,
    generation: u64,
    session: Option<Id>,
    ctx: Option<ExecutionContext>,
    guard: Option<SessionGuard>,
    seq: u64,
    decisions: u32,
    obs_seq: u32,
    open: Option<Decision>,
    stopped: bool,
}

impl<S: Scenario> ScenarioAdapter<S> {
    pub fn new(scenario: S) -> Self {
        Self {
            scenario,
            generation: 0,
            session: None,
            ctx: None,
            guard: None,
            seq: 0,
            decisions: 0,
            obs_seq: 0,
            open: None,
            stopped: false,
        }
    }

    pub fn generation(&self) -> u64 {
        self.generation
    }

    fn emit(&mut self, out: &mut Vec<Envelope>, body: Command) {
        let seq = self.seq;
        self.seq += 1;
        out.push(Envelope {
            protocol: PROTOCOL.into(),
            session: self.session.clone().expect("session set in begin"),
            context: self.ctx.clone().expect("context set in begin"),
            seq,
            command: cid(&format!("a{seq}")),
            body,
        });
    }

    fn pump(&mut self, out: &mut Vec<Envelope>) {
        if self.stopped || self.open.is_some() {
            return;
        }
        let eligible = self.scenario.eligible();
        if eligible.is_empty() {
            return;
        }
        let d_id = cid(&format!("d{}", self.decisions));
        self.decisions += 1;
        let decision = Decision {
            id: d_id,
            context: self.ctx.clone().expect("context set in begin"),
            trigger: self.scenario.trigger(),
            eligible,
            excluded: BTreeMap::new(),
            chosen: None,
        };
        self.guard
            .as_mut()
            .expect("guard set in begin")
            .note_offered(decision.clone());
        self.open = Some(decision.clone());
        self.emit(out, Command::Offer { decision });
    }

    fn apply_permitted(&mut self, out: &mut Vec<Envelope>, cmd: Id, decision: Id, choice: Id) {
        let open = self
            .open
            .take()
            .expect("SessionGuard only authorizes an open decision");
        assert_eq!(open.id, decision, "permitted decision must match open offer");

        // 1. Acknowledge dispatch exactly once.
        self.emit(
            out,
            Command::Ack {
                of: cmd,
                status: CommandStatus::Applied,
                detail: None,
            },
        );

        // 2. Execute against the live GeometerDb scenario.
        let step = self.scenario.step(&choice);

        // 3. Emit terminal settlement with actual observed accesses.
        self.emit(
            out,
            Command::Settle {
                decision,
                choice,
                phase: step.phase,
                accesses: Some(step.accesses),
                detail: step.detail,
            },
        );

        // 4. Emit domain observations for invariant monitors.
        let ctx = self.ctx.clone().expect("context set in begin");
        let source = cid(self.scenario.adapter_source());
        for ob in step.observations {
            let obs_id = cid(&format!("g{}.obs.{}", self.generation, self.obs_seq));
            self.obs_seq += 1;
            let seq = self.seq;
            let observation = Observation {
                id: obs_id,
                context: ctx.clone(),
                seq,
                phase: ob.phase,
                source: source.clone(),
                actor: ob.actor,
                principal: None,
                action: None,
                intent: None,
                attempt: None,
                op: ob.op,
                footprints: ob.footprints,
                entities: vec![],
                values: ob.values,
                txn: None,
                causes: vec![],
                observer: true,
            };
            self.emit(out, Command::Observe { observation });
        }

        // 5. Offer next eligible decision (if any).
        self.pump(out);
    }
}

impl<S: Scenario> Adapter for ScenarioAdapter<S> {
    fn begin(&mut self, session: &Id, trial: &Id) -> Result<ExecutionContext, String> {
        self.generation += 1;
        self.scenario.reset(self.generation)?;

        let ctx = ExecutionContext::TestTrial {
            campaign: None,
            trial: trial.clone(),
            generation: Some(self.generation),
        };
        self.session = Some(session.clone());
        self.ctx = Some(ctx.clone());
        self.guard = Some(SessionGuard::with_context(session.clone(), ctx.clone()));
        self.seq = 0;
        self.decisions = 0;
        self.obs_seq = 0;
        self.open = None;
        self.stopped = false;
        Ok(ctx)
    }

    fn exchange(&mut self, inbox: &[Envelope]) -> Vec<Envelope> {
        let mut out = Vec::new();
        for env in inbox {
            let receipt = self
                .guard
                .as_mut()
                .expect("guard initialized in begin")
                .receive(&env.encode());
            match receipt.effect {
                Some(Effect::Apply { decision, choice }) => {
                    self.apply_permitted(&mut out, env.command.clone(), decision, choice);
                }
                Some(Effect::Stop(_)) => {
                    self.stopped = true;
                }
                Some(_) | None => {
                    // Rejected/duplicate/stale/out-of-order envelopes never dispatch or settle.
                }
            }
        }
        if inbox.is_empty() {
            self.pump(&mut out);
        }
        out
    }
}
