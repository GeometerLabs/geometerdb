// Purpose: End-to-end native Rust `geo-search` (Exhaustive, SleepSets, SourceDpor + conformance)
//          and `geo-replay` (`shrink`) concurrency, erasure, and action-lifecycle verification
//          suite against real in-memory SQLite `GeometerDb` instances.
// Architectural layer: Standalone verification workspace (`explore-tests/tests/`).

use geo_contracts::{Id, Minimality, SearchBudget, SearchStrategy};
use geo_replay::shrink::{self, Config as ShrinkConfig};
use geo_replay::Runner;
use geo_search::conformance;
use geo_search::{permits_for, Config, Dependence, End, Explorer};

use geometerdb_explore_tests::action_scenario::{
    check_action_invariants, ActionBugMode, ActionScenario, ActionScenarioConfig,
};
use geometerdb_explore_tests::erasure_scenario::{
    check_erasure_invariants, ErasureBugMode, ErasureScenario, ErasureScenarioConfig,
};
use geometerdb_explore_tests::protocol::{cid, ScenarioAdapter};
use geometerdb_explore_tests::shrink_harness::{
    action_obligation, build_action_witness, build_erasure_witness, erasure_obligation,
    ActionShrinkRunner, ErasureShrinkRunner,
};

fn expected_probes() -> &'static [&'static str] {
    &[
        "retransmitted-permit",
        "second-permit",
        "unoffered-decision",
        "ineligible-choice",
        "stale-permit",
        "out-of-order-permit",
    ]
}

#[test]
fn adapter_conformance_erasure_and_refusal_without_evidence() {
    // 1. Soundness gate: reductions MUST be refused without adapter conformance evidence.
    let no_evidence_err = Explorer::new(Config {
        campaign: cid("erasure-no-evidence"),
        strategy: SearchStrategy::SourceDpor,
        seed: 1,
        budget: SearchBudget {
            trials: 16,
            depth: 8,
            permits: permits_for(16, 8),
        },
        dependence: Dependence::default(),
    })
    .err()
    .expect("SourceDpor without conformance evidence must be rejected");
    assert!(
        no_evidence_err.contains("conformance evidence"),
        "unexpected refusal message: {no_evidence_err}"
    );

    // 2. Run geo_search::conformance::check on the real GeometerDb erasure adapter.
    let mut adapter = ScenarioAdapter::new(ErasureScenario::new(ErasureScenarioConfig::default()));
    let report = conformance::check(
        "geometerdb-erasure",
        &mut adapter,
        SearchBudget {
            trials: 12,
            depth: 8,
            permits: permits_for(12, 8),
        },
    );
    assert!(
        report.passed(),
        "erasure adapter failed conformance: findings={:?} halted={:?}",
        report.findings,
        report.reach.halted
    );
    assert!(report.findings.is_empty());
    for probe in expected_probes() {
        assert!(
            report.probes.iter().any(|p| p == probe),
            "missing conformance probe '{probe}' in {:?}",
            report.probes
        );
    }
    let evidence = report
        .evidence()
        .expect("passing conformance report must yield Evidence");
    assert_eq!(evidence.adapter(), "geometerdb-erasure");
    eprintln!(
        "[conformance:erasure] PASS trials={} permits={} probes={:?}",
        report.reach.trials, report.reach.permits, report.probes
    );
}

#[test]
fn erasure_concurrent_write_guard_ppr_exhaustive_sleep_sets_and_source_dpor() {
    let cfg_clean = ErasureScenarioConfig::default();

    // Step 1: Earn conformance evidence.
    let mut conf_adapter = ScenarioAdapter::new(ErasureScenario::new(cfg_clean.clone()));
    let conf = conformance::check(
        "geometerdb-erasure",
        &mut conf_adapter,
        SearchBudget {
            trials: 16,
            depth: 8,
            permits: permits_for(16, 8),
        },
    );
    assert!(conf.passed(), "conformance findings: {:?}", conf.findings);
    let evidence = conf.evidence().expect("conformance evidence");

    let run_strategy = |strategy: SearchStrategy, dep: Dependence| {
        let mut adapter = ScenarioAdapter::new(ErasureScenario::new(cfg_clean.clone()));
        let budget = SearchBudget {
            trials: 500,
            depth: 10,
            permits: permits_for(500, 10),
        };
        let mut explorer = Explorer::new(Config {
            campaign: cid(&format!("erasure-{}", strategy.as_str())),
            strategy,
            seed: 42,
            budget,
            dependence: dep,
        })
        .expect("create explorer");

        let mut crash_fault_seen = 0usize;
        let mut violations = Vec::new();
        while let Some(trial) = explorer.next_trial(&mut adapter) {
            assert!(
                matches!(trial.end, End::Complete | End::SleepBlocked),
                "unexpected trial end {:?} in {:?}",
                trial.end,
                strategy
            );
            assert_eq!(trial.unobserved, 0, "all settlements must report accesses");
            if trial
                .schedule
                .iter()
                .any(|a| a.id.as_str() == "forget_s_crash_restart")
            {
                crash_fault_seen += 1;
            }
            if let Err(vs) = check_erasure_invariants(&trial.observations) {
                violations.push((trial.id.to_string(), vs));
            }
        }
        let reach = explorer.reach();
        assert!(
            violations.is_empty(),
            "erasure invariant violations under {strategy:?}: {violations:?}"
        );
        assert!(reach.finished, "{strategy:?} did not finish: {reach:?}");
        assert!(reach.halted.is_none(), "{strategy:?} halted: {:?}", reach.halted);
        assert_eq!(reach.invalid, 0);
        assert_eq!(reach.depth_cut, 0);
        assert!(
            crash_fault_seen > 0,
            "{strategy:?} never exercised crash/restart fault alternative"
        );
        assert!(
            !reach.notes.iter().any(|n| n.contains("degraded")),
            "{strategy:?} unexpectedly degraded: {:?}",
            reach.notes
        );
        reach
    };

    let exh = run_strategy(SearchStrategy::Exhaustive, Dependence::default());
    let sleep = run_strategy(
        SearchStrategy::SleepSets,
        Dependence::default().with_evidence(evidence.clone()),
    );
    let dpor = run_strategy(
        SearchStrategy::SourceDpor,
        Dependence::default().with_evidence(evidence),
    );

    eprintln!(
        "[erasure] Exhaustive: trials={} complete={} permits={} decisions={}",
        exh.trials, exh.complete, exh.permits, exh.decisions
    );
    eprintln!(
        "[erasure] SleepSets:  trials={} complete={} sleep_blocked={} pruned={} permits={}",
        sleep.trials, sleep.complete, sleep.sleep_blocked, sleep.pruned, sleep.permits
    );
    eprintln!(
        "[erasure] SourceDpor: trials={} complete={} sleep_blocked={} pruned={} permits={}",
        dpor.trials, dpor.complete, dpor.sleep_blocked, dpor.pruned, dpor.permits
    );

    // Partial-order reduction assertions: both SleepSets and SourceDpor MUST prune redundant orders.
    assert!(sleep.pruned > 0, "SleepSets should prune commuting schedules");
    assert!(dpor.pruned > 0, "SourceDpor should prune commuting schedules");
    assert!(
        sleep.complete < exh.complete,
        "SleepSets complete ({}) must be < Exhaustive ({})",
        sleep.complete,
        exh.complete
    );
    assert!(
        dpor.trials < exh.trials,
        "SourceDpor trials ({}) must be < Exhaustive ({})",
        dpor.trials,
        exh.trials
    );
    assert!(
        dpor.trials <= sleep.trials,
        "SourceDpor trials ({}) should be <= SleepSets ({})",
        dpor.trials,
        sleep.trials
    );
}

#[test]
fn adapter_conformance_action_lifecycle() {
    let mut adapter = ScenarioAdapter::new(ActionScenario::new(ActionScenarioConfig::default()));
    let report = conformance::check(
        "geometerdb-action",
        &mut adapter,
        SearchBudget {
            trials: 12,
            depth: 10,
            permits: permits_for(12, 10),
        },
    );
    assert!(
        report.passed(),
        "action adapter failed conformance: findings={:?} halted={:?}",
        report.findings,
        report.reach.halted
    );
    assert!(report.findings.is_empty());
    for probe in expected_probes() {
        assert!(
            report.probes.iter().any(|p| p == probe),
            "missing conformance probe '{probe}' in {:?}",
            report.probes
        );
    }
    let evidence = report
        .evidence()
        .expect("passing conformance report must yield Evidence");
    assert_eq!(evidence.adapter(), "geometerdb-action");
    eprintln!(
        "[conformance:action] PASS trials={} permits={} probes={:?}",
        report.reach.trials, report.reach.permits, report.probes
    );
}

#[test]
fn action_lifecycle_lost_ack_and_policy_supersession_dpor_and_sleep_sets() {
    let cfg_clean = ActionScenarioConfig::default();

    // Step 1: Earn conformance evidence.
    let mut conf_adapter = ScenarioAdapter::new(ActionScenario::new(cfg_clean.clone()));
    let conf = conformance::check(
        "geometerdb-action",
        &mut conf_adapter,
        SearchBudget {
            trials: 16,
            depth: 10,
            permits: permits_for(16, 10),
        },
    );
    assert!(conf.passed(), "conformance findings: {:?}", conf.findings);
    let evidence = conf.evidence().expect("conformance evidence");

    let run_strategy = |strategy: SearchStrategy, dep: Dependence| {
        let mut adapter = ScenarioAdapter::new(ActionScenario::new(cfg_clean.clone()));
        let budget = SearchBudget {
            trials: 4_000,
            depth: 12,
            permits: permits_for(4_000, 12),
        };
        let mut explorer = Explorer::new(Config {
            campaign: cid(&format!("action-{}", strategy.as_str())),
            strategy,
            seed: 7,
            budget,
            dependence: dep,
        })
        .expect("create explorer");

        let mut lost_ack_trials = 0usize;
        let mut reconcile_trials = 0usize;
        let mut violations = Vec::new();
        while let Some(trial) = explorer.next_trial(&mut adapter) {
            assert!(
                matches!(trial.end, End::Complete | End::SleepBlocked),
                "unexpected trial end {:?} in {:?}",
                trial.end,
                strategy
            );
            assert_eq!(trial.unobserved, 0);
            if trial
                .schedule
                .iter()
                .any(|a| a.id.as_str() == "a_commit_lost_ack")
            {
                lost_ack_trials += 1;
            }
            if trial.schedule.iter().any(|a| a.id.as_str() == "a_reconcile") {
                reconcile_trials += 1;
            }
            if let Err(vs) = check_action_invariants(&trial.observations) {
                violations.push((trial.id.to_string(), vs));
            }
        }
        let reach = explorer.reach();
        assert!(
            violations.is_empty(),
            "action lifecycle invariant violations under {strategy:?}: {violations:?}"
        );
        assert!(reach.finished, "{strategy:?} did not finish: {reach:?}");
        assert!(reach.halted.is_none(), "{strategy:?} halted: {:?}", reach.halted);
        assert_eq!(reach.invalid, 0);
        assert_eq!(reach.depth_cut, 0);
        assert!(
            lost_ack_trials > 0 && reconcile_trials > 0,
            "{strategy:?} must exercise lost-ack ({lost_ack_trials}) and reconcile_action ({reconcile_trials})"
        );
        assert!(
            !reach.notes.iter().any(|n| n.contains("degraded")),
            "{strategy:?} unexpectedly degraded: {:?}",
            reach.notes
        );
        reach
    };

    let exh = run_strategy(SearchStrategy::Exhaustive, Dependence::default());
    let sleep = run_strategy(
        SearchStrategy::SleepSets,
        Dependence::default().with_evidence(evidence.clone()),
    );
    let dpor = run_strategy(
        SearchStrategy::SourceDpor,
        Dependence::default().with_evidence(evidence),
    );

    eprintln!(
        "[action]  Exhaustive: trials={} complete={} permits={} decisions={}",
        exh.trials, exh.complete, exh.permits, exh.decisions
    );
    eprintln!(
        "[action]  SleepSets:  trials={} complete={} sleep_blocked={} pruned={} permits={}",
        sleep.trials, sleep.complete, sleep.sleep_blocked, sleep.pruned, sleep.permits
    );
    eprintln!(
        "[action]  SourceDpor: trials={} complete={} sleep_blocked={} pruned={} permits={}",
        dpor.trials, dpor.complete, dpor.sleep_blocked, dpor.pruned, dpor.permits
    );

    assert!(sleep.pruned > 0, "SleepSets must prune redundant action schedules");
    assert!(dpor.pruned > 0, "SourceDpor must prune redundant action schedules");
    assert!(
        sleep.complete < exh.complete,
        "SleepSets complete ({}) must be < Exhaustive ({})",
        sleep.complete,
        exh.complete
    );
    assert!(
        dpor.trials < exh.trials,
        "SourceDpor trials ({}) must be < Exhaustive ({})",
        dpor.trials,
        exh.trials
    );
}

#[test]
fn broken_erasure_variant_found_by_dpor_and_shrunk_by_geo_replay() {
    let buggy_cfg = ErasureScenarioConfig {
        bug_mode: ErasureBugMode::SkipErasedWriteBarrier,
        ..Default::default()
    };

    // 1. Earn conformance on the buggy adapter (it still obeys the exploration protocol cleanly).
    let mut conf_adapter = ScenarioAdapter::new(ErasureScenario::new(buggy_cfg.clone()));
    let conf = conformance::check(
        "geometerdb-erasure-buggy",
        &mut conf_adapter,
        SearchBudget {
            trials: 12,
            depth: 8,
            permits: permits_for(12, 8),
        },
    );
    assert!(conf.passed(), "buggy adapter conformance: {:?}", conf.findings);
    let evidence = conf.evidence().expect("evidence");

    // 2. Run geo-search SourceDpor to discover a counterexample schedule.
    let mut adapter = ScenarioAdapter::new(ErasureScenario::new(buggy_cfg));
    let mut explorer = Explorer::new(Config {
        campaign: cid("erasure-bug-hunt"),
        strategy: SearchStrategy::SourceDpor,
        seed: 1,
        budget: SearchBudget {
            trials: 128,
            depth: 10,
            permits: permits_for(128, 10),
        },
        dependence: Dependence::default().with_evidence(evidence),
    })
    .expect("create buggy explorer");

    let mut counterexample_schedule: Option<Vec<Id>> = None;
    let mut counterexample_reason = Vec::new();
    while let Some(trial) = explorer.next_trial(&mut adapter) {
        if let Err(vs) = check_erasure_invariants(&trial.observations) {
            counterexample_schedule = Some(trial.schedule.iter().map(|a| a.id.clone()).collect());
            counterexample_reason = vs;
            break;
        }
    }
    let sched = counterexample_schedule
        .expect("geo-search SourceDpor MUST find the erased-subject resurrection counterexample");
    eprintln!(
        "[shrink:erasure] geo-search found counterexample in {} trials: schedule={:?} reasons={:?}",
        explorer.reach().trials,
        sched.iter().map(|i| i.as_str()).collect::<Vec<_>>(),
        counterexample_reason
    );

    // 3. Shrink the counterexample with geo_replay::shrink!
    let witness = build_erasure_witness(&sched);
    let oblig = erasure_obligation();
    let mut runner = ErasureShrinkRunner::new(ErasureBugMode::SkipErasedWriteBarrier);
    let shrunk = shrink::shrink(&oblig, witness, &mut runner, &ShrinkConfig::default())
        .expect("geo_replay::shrink must succeed");

    let r = &shrunk.report;
    let kept_nodes: Vec<&str> = shrunk
        .witness
        .recipe
        .graph
        .nodes
        .iter()
        .map(|n| n.id.as_str())
        .collect();
    let kept_forced: Vec<&str> = shrunk.witness.forced.iter().map(|i| i.as_str()).collect();
    eprintln!(
        "[shrink:erasure] minimality={:?} nodes: {} -> {} ({:?}), forced: {} -> {} ({:?}), inputs: {} -> {}, runs={}",
        r.minimality,
        r.original.nodes,
        r.result.nodes,
        kept_nodes,
        r.original.forced,
        r.result.forced,
        kept_forced,
        r.original.inputs,
        r.result.inputs,
        r.runs
    );

    assert_eq!(r.minimality, Minimality::OneMinimal);
    assert!(
        r.result.nodes < r.original.nodes,
        "noise nodes must be stripped ({} -> {})",
        r.original.nodes,
        r.result.nodes
    );
    assert!(
        r.result.forced < r.original.forced,
        "redundant forced decisions must be stripped ({} -> {})",
        r.original.forced,
        r.result.forced
    );
    assert!(
        r.result.inputs < r.original.inputs,
        "unused literal inputs must be stripped ({} -> {})",
        r.original.inputs,
        r.result.inputs
    );
    assert!(kept_nodes.contains(&"setup_db"), "declared setup must be kept");
    assert!(kept_nodes.contains(&"ep_write_s"), "buggy write must be kept");
    assert!(
        kept_nodes.contains(&"forget_s") || kept_nodes.contains(&"forget_s_crash_restart"),
        "erasure node must be kept"
    );
    assert!(
        !kept_nodes.contains(&"policy_supersede") && !kept_nodes.contains(&"recall_other"),
        "unrelated noise nodes must be removed: {kept_nodes:?}"
    );

    // 4. Independent replay on a fresh runner: buggy reproduces, fixed passes!
    let mut fresh_buggy = ErasureShrinkRunner::new(ErasureBugMode::SkipErasedWriteBarrier);
    let replay_buggy = fresh_buggy.run(&shrunk.witness).expect("replay buggy");
    assert!(replay_buggy.violated(&oblig.digest));

    let mut fresh_fixed = ErasureShrinkRunner::new(ErasureBugMode::None);
    let replay_fixed = fresh_fixed.run(&shrunk.witness).expect("replay fixed");
    assert!(
        !replay_fixed.violated(&oblig.digest),
        "fixed GeometerDb must NOT violate on the shrunk reproducer"
    );
}

#[test]
fn broken_action_variant_found_by_dpor_and_shrunk_by_geo_replay() {
    let buggy_cfg = ActionScenarioConfig {
        bug_mode: ActionBugMode::SkipPolicyRecheckOnCommit,
        include_lost_ack_fault: false,
        include_agent_b: true,
        include_audit_observer: true,
    };

    // 1. Earn conformance on the buggy action adapter.
    let mut conf_adapter = ScenarioAdapter::new(ActionScenario::new(buggy_cfg.clone()));
    let conf = conformance::check(
        "geometerdb-action-buggy",
        &mut conf_adapter,
        SearchBudget {
            trials: 12,
            depth: 10,
            permits: permits_for(12, 10),
        },
    );
    assert!(conf.passed(), "buggy action conformance: {:?}", conf.findings);
    let evidence = conf.evidence().expect("evidence");

    // 2. Run geo-search SourceDpor to discover the commit-against-superseded-policy counterexample.
    let mut adapter = ScenarioAdapter::new(ActionScenario::new(buggy_cfg));
    let mut explorer = Explorer::new(Config {
        campaign: cid("action-bug-hunt"),
        strategy: SearchStrategy::SourceDpor,
        seed: 1,
        budget: SearchBudget {
            trials: 256,
            depth: 10,
            permits: permits_for(256, 10),
        },
        dependence: Dependence::default().with_evidence(evidence),
    })
    .expect("create buggy action explorer");

    let mut counterexample_schedule: Option<Vec<Id>> = None;
    let mut counterexample_reason = Vec::new();
    while let Some(trial) = explorer.next_trial(&mut adapter) {
        if let Err(vs) = check_action_invariants(&trial.observations) {
            counterexample_schedule = Some(trial.schedule.iter().map(|a| a.id.clone()).collect());
            counterexample_reason = vs;
            break;
        }
    }
    let sched = counterexample_schedule
        .expect("geo-search SourceDpor MUST find the superseded-policy commit counterexample");
    eprintln!(
        "[shrink:action]  geo-search found counterexample in {} trials: schedule={:?} reasons={:?}",
        explorer.reach().trials,
        sched.iter().map(|i| i.as_str()).collect::<Vec<_>>(),
        counterexample_reason
    );

    // 3. Shrink the counterexample with geo_replay::shrink!
    let witness = build_action_witness(&sched);
    let oblig = action_obligation();
    let mut runner = ActionShrinkRunner::new(ActionBugMode::SkipPolicyRecheckOnCommit);
    let shrunk = shrink::shrink(&oblig, witness, &mut runner, &ShrinkConfig::default())
        .expect("geo_replay::shrink must succeed");

    let r = &shrunk.report;
    let kept_nodes: Vec<&str> = shrunk
        .witness
        .recipe
        .graph
        .nodes
        .iter()
        .map(|n| n.id.as_str())
        .collect();
    let kept_forced: Vec<&str> = shrunk.witness.forced.iter().map(|i| i.as_str()).collect();
    eprintln!(
        "[shrink:action]  minimality={:?} nodes: {} -> {} ({:?}), forced: {} -> {} ({:?}), inputs: {} -> {}, runs={}",
        r.minimality,
        r.original.nodes,
        r.result.nodes,
        kept_nodes,
        r.original.forced,
        r.result.forced,
        kept_forced,
        r.original.inputs,
        r.result.inputs,
        r.runs
    );

    assert_eq!(r.minimality, Minimality::OneMinimal);
    assert!(
        r.result.nodes < r.original.nodes,
        "noise nodes must be stripped ({} -> {})",
        r.original.nodes,
        r.result.nodes
    );
    assert!(
        r.result.forced < r.original.forced,
        "redundant forced decisions must be stripped ({} -> {})",
        r.original.forced,
        r.result.forced
    );
    assert!(
        r.result.inputs < r.original.inputs,
        "unused literal inputs must be stripped ({} -> {})",
        r.original.inputs,
        r.result.inputs
    );
    assert!(kept_nodes.contains(&"setup_db"));
    assert!(kept_nodes.contains(&"tighten_policy"));
    assert!(
        !kept_nodes.contains(&"read_audit_unrelated"),
        "unrelated audit read must be stripped: {kept_nodes:?}"
    );

    // 4. Independent replay on a fresh runner: buggy reproduces, fixed passes!
    let mut fresh_buggy = ActionShrinkRunner::new(ActionBugMode::SkipPolicyRecheckOnCommit);
    let replay_buggy = fresh_buggy.run(&shrunk.witness).expect("replay buggy");
    assert!(replay_buggy.violated(&oblig.digest));

    let mut fresh_fixed = ActionShrinkRunner::new(ActionBugMode::None);
    let replay_fixed = fresh_fixed.run(&shrunk.witness).expect("replay fixed");
    assert!(
        !replay_fixed.violated(&oblig.digest),
        "fixed GeometerDb must NOT violate on the shrunk reproducer"
    );
}
