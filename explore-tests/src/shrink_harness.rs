// Purpose: `geo_replay::Runner` implementations and witness builders for minimizing real
//          `GeometerDb` counterexamples discovered by `geo-search` under controlled bug toggles.
// Architectural layer: Standalone verification workspace (`explore-tests/`).

use std::collections::{BTreeMap, BTreeSet};

use geo_contracts::{
    ActionGraph, ActionNode, Actor, Attribution, Binding, Boundary, CheckResult, CheckVerdict,
    Digest, Expectation, Id, IntentLevel, NodeOutcome, Observation, OperationRef, Stage, Value,
    WorkloadRecipe,
};
use geo_replay::{Checked, Obligation, Observed, Runner, Witness};

use crate::action_scenario::{
    check_action_invariants, ActionBugMode, ActionScenario, ActionScenarioConfig,
};
use crate::erasure_scenario::{
    check_erasure_invariants, ErasureBugMode, ErasureScenario, ErasureScenarioConfig,
};
use crate::protocol::{cid, Scenario};

fn mk_actor(name: &str) -> Actor {
    Actor {
        id: cid(name),
        principal: Some(name.into()),
        entities: vec![],
        authority: None,
    }
}

fn mk_node(
    id: &str,
    actor: &str,
    stage: Stage,
    op_name: &str,
    after: &[&str],
    inputs: BTreeMap<String, Binding>,
) -> ActionNode {
    ActionNode {
        id: cid(id),
        actor: cid(actor),
        stage,
        op: OperationRef {
            boundary: Boundary::Sql,
            name: op_name.into(),
        },
        inputs,
        outputs: BTreeMap::new(),
        after: after.iter().map(|s| cid(s)).collect(),
        source: None,
        expect: Some(Expectation::Write),
        completion: None,
        workflow: None,
        retry_of: None,
    }
}

fn mk_observation(
    source: &str,
    idx: usize,
    step_obs: &crate::protocol::StepObservation,
) -> Observation {
    Observation {
        id: cid(&format!("shrink.obs.{idx}")),
        context: geo_contracts::ExecutionContext::TestTrial {
            campaign: None,
            trial: cid("shrink"),
            generation: Some(1),
        },
        seq: idx as u64,
        phase: step_obs.phase,
        source: cid(source),
        actor: step_obs.actor.clone(),
        principal: None,
        action: None,
        intent: None,
        attempt: None,
        op: step_obs.op.clone(),
        footprints: step_obs.footprints.clone(),
        entities: vec![],
        values: step_obs.values.clone(),
        txn: None,
        causes: vec![],
        observer: true,
    }
}

// ---------------------------------------------------------------------------
// Scenario 1 (Erasure) Shrink Runner & Witness Builder
// ---------------------------------------------------------------------------

pub fn erasure_obligation() -> Obligation {
    Obligation {
        rule: cid("no-erased-subject-resurrection"),
        digest: Digest::of(b"geometerdb/rule/no-erased-subject-resurrection/v1"),
    }
}

/// Build a `geo_replay::Witness` from a counterexample schedule discovered by `geo-search`
/// on `ErasureScenario` (carrying declared `Setup` + all executed action nodes + extra literal
/// inputs so `geo_replay::shrink` exercises node, decision, input, and value minimization).
pub fn build_erasure_witness(counterexample_schedule: &[Id]) -> Witness {
    let mut noise_inputs = BTreeMap::new();
    noise_inputs.insert(
        "trace_tag".into(),
        Binding::Literal {
            value: Value::str("debug-trace-payload-verbose"),
        },
    );
    noise_inputs.insert(
        "retry_hint".into(),
        Binding::Literal {
            value: Value::int(42),
        },
    );

    let forget_node_id = if counterexample_schedule
        .iter()
        .any(|id| id.as_str() == "forget_s_crash_restart")
    {
        "forget_s_crash_restart"
    } else {
        "forget_s"
    };

    let nodes = vec![
        mk_node(
            "setup_db",
            "system",
            Stage::Setup,
            "seed_geometerdb",
            &[],
            BTreeMap::new(),
        ),
        mk_node(
            "ep_write_s",
            "writer_s",
            Stage::Action,
            "write_guard_episode_s",
            &["setup_db"],
            noise_inputs.clone(),
        ),
        mk_node(
            "policy_supersede",
            "policy_admin",
            Stage::Action,
            "policy_supersede",
            &["setup_db"],
            BTreeMap::new(),
        ),
        mk_node(
            forget_node_id,
            "privacy_officer",
            Stage::Action,
            "forget_subject",
            &["setup_db"],
            BTreeMap::new(),
        ),
        mk_node(
            "recall_ppr",
            "reader_ppr",
            Stage::Action,
            "recall_ppr",
            &["setup_db"],
            BTreeMap::new(),
        ),
        mk_node(
            "recall_other",
            "reader_other",
            Stage::Action,
            "recall_other",
            &["setup_db"],
            BTreeMap::new(),
        ),
    ];

    let graph = ActionGraph {
        id: cid("erasure-counterexample"),
        actors: vec![
            mk_actor("system"),
            mk_actor("writer_s"),
            mk_actor("policy_admin"),
            mk_actor("privacy_officer"),
            mk_actor("reader_ppr"),
            mk_actor("reader_other"),
        ],
        slots: vec![],
        nodes,
    };

    let recipe = WorkloadRecipe {
        id: cid("erasure-witness-recipe"),
        graph,
        sources: vec![],
        evidence: vec![],
        pins: None,
        parameters: BTreeMap::new(),
        gaps: vec![],
        replayable: true,
    };

    Witness {
        recipe,
        forced: counterexample_schedule.to_vec(),
    }
}

pub struct ErasureShrinkRunner {
    bug_mode: ErasureBugMode,
    generation: u64,
}

impl ErasureShrinkRunner {
    pub fn new(bug_mode: ErasureBugMode) -> Self {
        Self {
            bug_mode,
            generation: 0,
        }
    }
}

impl Runner for ErasureShrinkRunner {
    fn node_of(&self, alternative: &Id) -> Option<Id> {
        Some(alternative.clone())
    }

    fn run(&mut self, w: &Witness) -> Result<Observed, String> {
        self.generation += 1;
        let mut scenario = ErasureScenario::new(ErasureScenarioConfig {
            bug_mode: self.bug_mode,
            include_crash_fault: true,
            include_other_reader: true,
            include_policy_update: true,
        });
        scenario.reset(self.generation)?;

        let kept_actions: BTreeSet<Id> = w
            .recipe
            .graph
            .nodes
            .iter()
            .filter(|n| n.stage != Stage::Setup)
            .map(|n| n.id.clone())
            .collect();

        let mut outcomes = Vec::new();
        // Record declared setup node as succeeded.
        for n in w.recipe.graph.nodes.iter().filter(|n| n.stage == Stage::Setup) {
            outcomes.push(NodeOutcome {
                node: n.id.clone(),
                expected: n.expect,
                observed: Expectation::Write,
                status: Some(200),
                committed: 1,
                receipts: 0,
                completed: Some(true),
                attribution: Attribution::Carrier,
                detail: "verified fresh GeometerDb reset".into(),
            });
        }

        let mut executed: BTreeSet<Id> = w
            .recipe
            .graph
            .nodes
            .iter()
            .filter(|n| n.stage == Stage::Setup)
            .map(|n| n.id.clone())
            .collect();
        let mut forced_idx = 0usize;
        let mut schedule = Vec::new();
        let mut observations = Vec::new();
        let mut divergence = None;

        loop {
            let ready: Vec<Id> = scenario
                .eligible()
                .into_iter()
                .map(|a| a.id)
                .filter(|id| kept_actions.contains(id) && !executed.contains(id))
                .filter(|id| {
                    w.recipe
                        .graph
                        .nodes
                        .iter()
                        .find(|n| &n.id == id)
                        .is_some_and(|n| n.after.iter().all(|dep| executed.contains(dep)))
                })
                .collect();

            if ready.is_empty() {
                break;
            }

            let chosen = if let Some(next_forced) = w.forced.get(forced_idx) {
                if ready.contains(next_forced) {
                    forced_idx += 1;
                    next_forced.clone()
                } else {
                    let held: BTreeSet<&Id> = w.forced[forced_idx..].iter().collect();
                    match ready.iter().find(|id| !held.contains(id)) {
                        Some(default_pick) => default_pick.clone(),
                        None => {
                            divergence = Some(format!(
                                "forced decision '{}' was not eligible among {:?}",
                                next_forced, ready
                            ));
                            break;
                        }
                    }
                }
            } else {
                ready[0].clone()
            };

            let step = scenario.step(&chosen);
            for ob in &step.observations {
                observations.push(mk_observation("erasure-shrink-runner", observations.len(), ob));
            }
            executed.insert(chosen.clone());
            schedule.push(chosen.clone());

            let node_expect = w
                .recipe
                .graph
                .nodes
                .iter()
                .find(|n| n.id == chosen)
                .and_then(|n| n.expect);
            outcomes.push(NodeOutcome {
                node: chosen,
                expected: node_expect,
                observed: Expectation::Write,
                status: Some(200),
                committed: 1,
                receipts: 1,
                completed: Some(true),
                attribution: Attribution::Carrier,
                detail: "executed against GeometerDb".into(),
            });
        }

        if divergence.is_none() && forced_idx < w.forced.len() {
            divergence = Some(format!(
                "forced decision '{}' was never offered",
                w.forced[forced_idx]
            ));
        }

        let oblig = erasure_obligation();
        let verdict = match check_erasure_invariants(&observations) {
            Err(vs) => CheckResult {
                rule: oblig.rule.clone(),
                verdict: CheckVerdict::Violated,
                intent: IntentLevel::DeclaredContract,
                witnesses: schedule.clone(),
                detail: vs.join("; "),
            },
            Ok(()) => CheckResult {
                rule: oblig.rule.clone(),
                verdict: if observations.is_empty() {
                    CheckVerdict::Unexercised
                } else {
                    CheckVerdict::SatisfiedOnObservedExecution
                },
                intent: IntentLevel::DeclaredContract,
                witnesses: vec![],
                detail: "all erasure invariants held".into(),
            },
        };

        Ok(Observed {
            checks: vec![Checked {
                digest: oblig.digest,
                result: verdict,
            }],
            outcomes,
            schedule,
            divergence,
            complete: true,
        })
    }
}

// ---------------------------------------------------------------------------
// Scenario 2 (Action Lifecycle) Shrink Runner & Witness Builder
// ---------------------------------------------------------------------------

pub fn action_obligation() -> Obligation {
    Obligation {
        rule: cid("no-commit-against-superseded-policy"),
        digest: Digest::of(b"geometerdb/rule/no-commit-against-superseded-policy/v1"),
    }
}

pub fn build_action_witness(counterexample_schedule: &[Id]) -> Witness {
    let mut noise_inputs = BTreeMap::new();
    noise_inputs.insert(
        "correlation_label".into(),
        Binding::Literal {
            value: Value::str("billing-credit-run-001"),
        },
    );

    let a_commit_id = if counterexample_schedule
        .iter()
        .any(|id| id.as_str() == "a_commit_lost_ack")
    {
        "a_commit_lost_ack"
    } else {
        "a_commit_ok"
    };

    let mut nodes = vec![
        mk_node(
            "setup_db",
            "system",
            Stage::Setup,
            "seed_billing_db",
            &[],
            BTreeMap::new(),
        ),
        mk_node(
            "a_prepare",
            "agent_a",
            Stage::Action,
            "agent_a_prepare",
            &["setup_db"],
            noise_inputs,
        ),
        mk_node(
            a_commit_id,
            "agent_a",
            Stage::Action,
            "agent_a_commit",
            &["a_prepare"],
            BTreeMap::new(),
        ),
        mk_node(
            "b_prepare",
            "agent_b",
            Stage::Action,
            "agent_b_prepare",
            &["setup_db"],
            BTreeMap::new(),
        ),
        mk_node(
            "b_commit",
            "agent_b",
            Stage::Action,
            "agent_b_commit",
            &["b_prepare"],
            BTreeMap::new(),
        ),
        mk_node(
            "tighten_policy",
            "policy_tightener",
            Stage::Action,
            "tighten_policy",
            &["setup_db"],
            BTreeMap::new(),
        ),
        mk_node(
            "read_audit_unrelated",
            "audit_observer",
            Stage::Action,
            "read_audit_unrelated",
            &["setup_db"],
            BTreeMap::new(),
        ),
    ];

    if counterexample_schedule
        .iter()
        .any(|id| id.as_str() == "a_reconcile")
    {
        nodes.push(mk_node(
            "a_reconcile",
            "agent_a",
            Stage::Action,
            "agent_a_reconcile",
            &[a_commit_id],
            BTreeMap::new(),
        ));
    }

    let graph = ActionGraph {
        id: cid("action-counterexample"),
        actors: vec![
            mk_actor("system"),
            mk_actor("agent_a"),
            mk_actor("agent_b"),
            mk_actor("policy_tightener"),
            mk_actor("audit_observer"),
        ],
        slots: vec![],
        nodes,
    };

    let recipe = WorkloadRecipe {
        id: cid("action-witness-recipe"),
        graph,
        sources: vec![],
        evidence: vec![],
        pins: None,
        parameters: BTreeMap::new(),
        gaps: vec![],
        replayable: true,
    };

    Witness {
        recipe,
        forced: counterexample_schedule.to_vec(),
    }
}

pub struct ActionShrinkRunner {
    bug_mode: ActionBugMode,
    generation: u64,
}

impl ActionShrinkRunner {
    pub fn new(bug_mode: ActionBugMode) -> Self {
        Self {
            bug_mode,
            generation: 0,
        }
    }
}

impl Runner for ActionShrinkRunner {
    fn node_of(&self, alternative: &Id) -> Option<Id> {
        Some(alternative.clone())
    }

    fn run(&mut self, w: &Witness) -> Result<Observed, String> {
        self.generation += 1;
        let mut scenario = ActionScenario::new(ActionScenarioConfig {
            bug_mode: self.bug_mode,
            include_lost_ack_fault: true,
            include_agent_b: true,
            include_audit_observer: true,
        });
        scenario.reset(self.generation)?;

        let kept_actions: BTreeSet<Id> = w
            .recipe
            .graph
            .nodes
            .iter()
            .filter(|n| n.stage != Stage::Setup)
            .map(|n| n.id.clone())
            .collect();

        let mut outcomes = Vec::new();
        for n in w.recipe.graph.nodes.iter().filter(|n| n.stage == Stage::Setup) {
            outcomes.push(NodeOutcome {
                node: n.id.clone(),
                expected: n.expect,
                observed: Expectation::Write,
                status: Some(200),
                committed: 1,
                receipts: 0,
                completed: Some(true),
                attribution: Attribution::Carrier,
                detail: "verified fresh GeometerDb reset".into(),
            });
        }

        let mut executed: BTreeSet<Id> = w
            .recipe
            .graph
            .nodes
            .iter()
            .filter(|n| n.stage == Stage::Setup)
            .map(|n| n.id.clone())
            .collect();
        let mut forced_idx = 0usize;
        let mut schedule = Vec::new();
        let mut observations = Vec::new();
        let mut divergence = None;

        loop {
            let ready: Vec<Id> = scenario
                .eligible()
                .into_iter()
                .map(|a| a.id)
                .filter(|id| kept_actions.contains(id) && !executed.contains(id))
                .filter(|id| {
                    w.recipe
                        .graph
                        .nodes
                        .iter()
                        .find(|n| &n.id == id)
                        .is_some_and(|n| n.after.iter().all(|dep| executed.contains(dep)))
                })
                .collect();

            if ready.is_empty() {
                break;
            }

            let chosen = if let Some(next_forced) = w.forced.get(forced_idx) {
                if ready.contains(next_forced) {
                    forced_idx += 1;
                    next_forced.clone()
                } else {
                    let held: BTreeSet<&Id> = w.forced[forced_idx..].iter().collect();
                    match ready.iter().find(|id| !held.contains(id)) {
                        Some(default_pick) => default_pick.clone(),
                        None => {
                            divergence = Some(format!(
                                "forced decision '{}' was not eligible among {:?}",
                                next_forced, ready
                            ));
                            break;
                        }
                    }
                }
            } else {
                ready[0].clone()
            };

            let step = scenario.step(&chosen);
            for ob in &step.observations {
                observations.push(mk_observation("action-shrink-runner", observations.len(), ob));
            }
            executed.insert(chosen.clone());
            schedule.push(chosen.clone());

            let node_expect = w
                .recipe
                .graph
                .nodes
                .iter()
                .find(|n| n.id == chosen)
                .and_then(|n| n.expect);
            outcomes.push(NodeOutcome {
                node: chosen,
                expected: node_expect,
                observed: Expectation::Write,
                status: Some(200),
                committed: 1,
                receipts: 1,
                completed: Some(true),
                attribution: Attribution::Carrier,
                detail: "executed against GeometerDb".into(),
            });
        }

        if divergence.is_none() && forced_idx < w.forced.len() {
            divergence = Some(format!(
                "forced decision '{}' was never offered",
                w.forced[forced_idx]
            ));
        }

        let oblig = action_obligation();
        let verdict = match check_action_invariants(&observations) {
            Err(vs) => CheckResult {
                rule: oblig.rule.clone(),
                verdict: CheckVerdict::Violated,
                intent: IntentLevel::DeclaredContract,
                witnesses: schedule.clone(),
                detail: vs.join("; "),
            },
            Ok(()) => CheckResult {
                rule: oblig.rule.clone(),
                verdict: if observations.is_empty() {
                    CheckVerdict::Unexercised
                } else {
                    CheckVerdict::SatisfiedOnObservedExecution
                },
                intent: IntentLevel::DeclaredContract,
                witnesses: vec![],
                detail: "all action invariants held".into(),
            },
        };

        Ok(Observed {
            checks: vec![Checked {
                digest: oblig.digest,
                result: verdict,
            }],
            outcomes,
            schedule,
            divergence,
            complete: true,
        })
    }
}
