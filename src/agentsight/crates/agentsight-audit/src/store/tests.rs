//! Immutable event identity regression tests.

use agentsight_enforcement_protocol::{EnforcementStateEvent, EventIdentity};

use super::*;

fn event() -> SecurityEvent {
    SecurityEvent {
        event_id: Uuid::new_v4(),
        occurred_at_ns: 100,
        observed_at_ns: 101,
        identity: EventIdentity {
            binding_id: Uuid::new_v4(),
            agent_id: "agent".into(),
            agent_name: None,
            session_id: None,
            conversation_id: None,
            tool_call_id: None,
            pid: 42,
            process_start_time: 99,
            ppid: None,
            cgroup_id: None,
            protocol_version: agentsight_enforcement_protocol::PROTOCOL_VERSION,
            enforcer_version: "test".into(),
            actplane_revision: "test".into(),
        },
        kind: SecurityEventKind::EnforcementState(EnforcementStateEvent {
            policy_id: Some("policy".into()),
            policy_revision: Some(1),
            code: "ready".into(),
            ready: true,
            message: "policy installed".into(),
            dropped_events: None,
        }),
    }
}

#[test]
fn identical_event_replay_is_idempotent() {
    let store = AuditStore::open_in_memory().expect("store should open");
    let original = event();
    assert!(store.insert_event(&original).expect("first insert"));
    assert!(!store.insert_event(&original).expect("identical replay"));
    assert_eq!(store.event(original.event_id).unwrap(), Some(original));
    assert_eq!(store.summary().unwrap().total_events, 1);
}

#[test]
fn conflicting_event_replay_preserves_the_original_evidence() {
    let store = AuditStore::open_in_memory().expect("store should open");
    let original = event();
    store.insert_event(&original).expect("first insert");
    let mut changed_time = original.clone();
    changed_time.occurred_at_ns += 1;
    let mut changed_identity = original.clone();
    changed_identity.identity.agent_id = "other-agent".into();
    let mut changed_payload = original.clone();
    let SecurityEventKind::EnforcementState(state) = &mut changed_payload.kind else {
        unreachable!("fixture is an enforcement state");
    };
    state.code = "evidence_loss".into();
    state.dropped_events = Some(7);

    for conflicting in [changed_time, changed_identity, changed_payload] {
        assert!(
            matches!(
                store.insert_event(&conflicting),
                Err(AuditError::EventConflict(id)) if id == original.event_id
            ),
            "a reused ID must not acknowledge different immutable contents"
        );
        assert_eq!(
            store.event(original.event_id).unwrap(),
            Some(original.clone())
        );
    }
    let summary = store.summary().unwrap();
    assert_eq!(summary.total_events, 1);
    assert_eq!(summary.evidence_loss_events, 0);
}
