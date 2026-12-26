//! Dedicated unit test suite for [`MultiQueueScheduler`] (`C2-014`, `C2-017`, `C2-018`, `C2-019`).

use vortex_application::AppEvent;
use vortex_domain::{
    DownloadId, PostCompleteAction, Priority, Queue, QueueId, QueueSchedule, Weekday,
};

use super::{ActorExitDisposition, MultiQueueScheduler, SubmitDecision};

fn utc_ms(day: Weekday, hour: u16, minute: u16) -> i64 {
    let days_since_epoch = 4_i64 + i64::from(day as u8);
    let secs = days_since_epoch * 86_400 + i64::from(hour) * 3_600 + i64::from(minute) * 60;
    secs * 1_000
}

#[test]
fn two_phase_slot_reservation_commits_and_rolls_back_promoting_waiting_work() {
    let mut sched = MultiQueueScheduler::new(1);
    let q_main = QueueId::main_queue();
    let d1 = DownloadId::new();
    let d2 = DownloadId::new();

    assert_eq!(
        sched
            .try_reserve_slot(d1, &q_main, Priority::High, 1_000, false)
            .0,
        SubmitDecision::StartNow
    );
    assert!(sched.is_slot_reserved(d1));
    assert_eq!(sched.total_active_count(), 1);

    assert_eq!(
        sched
            .try_reserve_slot(d2, &q_main, Priority::Normal, 1_000, false)
            .0,
        SubmitDecision::Queued
    );
    assert!(!sched.is_slot_reserved(d2));

    // Rolling back uncommitted `d1` synchronously promotes `d2` as a reserved slot!
    let promoted = sched.rollback_reserved_slot(d1, 1_000, false);
    assert_eq!(promoted, vec![d2]);
    assert!(!sched.is_tracked(d1));
    assert!(sched.is_slot_reserved(d2));
    assert_eq!(sched.total_active_count(), 1);

    assert!(sched.commit_reserved_slot(d2));
    assert!(!sched.is_slot_reserved(d2));
    assert_eq!(sched.total_active_count(), 1);
}

#[test]
fn upsert_queue_preserves_main_tracks_global_limit_and_emits_excess_on_shrink() {
    let mut sched = MultiQueueScheduler::new(4);
    let q_main = QueueId::main_queue();
    let q_night = QueueId::new("night").unwrap();

    // Updating `"main"` MUST preserve `tracks_global_limit == true` and `enabled == true`.
    let _ = sched.upsert_queue(Queue {
        id: q_main.clone(),
        name: "Main".to_owned(),
        max_parallel: 1,
        speed_limit_bps: None,
        enabled: false,
        schedule: None,
        post_action: PostCompleteAction::None,
    });
    assert!(sched.queue_tracks_global_limit(&q_main));

    let _ = sched.upsert_queue(Queue {
        id: q_night.clone(),
        name: "Night".to_owned(),
        max_parallel: 2,
        speed_limit_bps: None,
        enabled: true,
        schedule: None,
        post_action: PostCompleteAction::None,
    });
    let d1 = DownloadId::new();
    let d2 = DownloadId::new();
    assert_eq!(
        sched.submit(d1, &q_night, Priority::High, 1_000, false).0,
        SubmitDecision::StartNow
    );
    assert_eq!(
        sched.submit(d2, &q_night, Priority::Low, 1_000, false).0,
        SubmitDecision::StartNow
    );

    let shrink_acts = sched.upsert_queue(Queue {
        id: q_night.clone(),
        name: "Night".to_owned(),
        max_parallel: 1,
        speed_limit_bps: None,
        enabled: true,
        schedule: None,
        post_action: PostCompleteAction::None,
    });
    assert_eq!(shrink_acts.to_pause_and_hold, vec![d2]);
    assert_eq!(sched.total_active_count(), 2);

    // Subsequent tick must NOT re-emit `d2` while `d2` is already in `pausing_for_hold`.
    let tick2 = sched.evaluate_tick(2_000, 1_000, false, false);
    assert_eq!(tick2.to_pause_and_hold, [] as [DownloadId; 0]);

    // Rolling back `pausing_for_hold` on transient pause failure causes next tick to retry `d2`!
    assert!(sched.rollback_pause_for_hold(d2));
    let tick3 = sched.evaluate_tick(3_000, 2_000, false, false);
    assert_eq!(tick3.to_pause_and_hold, vec![d2]);
}

#[test]
fn remove_queue_rekeys_all_tracked_entries_and_preserves_total_active() {
    let mut sched = MultiQueueScheduler::new(4);
    let q_slow = QueueId::new("slow").unwrap();
    let _ = sched.upsert_queue(Queue {
        id: q_slow.clone(),
        name: "Slow".to_owned(),
        max_parallel: 1,
        speed_limit_bps: Some(262_144),
        enabled: true,
        schedule: None,
        post_action: PostCompleteAction::None,
    });

    let d_act = DownloadId::new();
    let d_wait = DownloadId::new();
    assert_eq!(
        sched.submit(d_act, &q_slow, Priority::High, 1_000, false).0,
        SubmitDecision::StartNow
    );
    assert_eq!(
        sched
            .submit(d_wait, &q_slow, Priority::Normal, 1_000, false)
            .0,
        SubmitDecision::Queued
    );

    let outcome = sched.remove_queue(&q_slow);
    assert_eq!(outcome.migrated_active, vec![d_act]);
    assert_eq!(outcome.migrated_waiting, vec![d_wait]);
    assert_eq!(sched.download_queue(d_act), Some(&QueueId::main_queue()));
    assert_eq!(sched.download_queue(d_wait), Some(&QueueId::main_queue()));
    assert_eq!(sched.total_active_count(), 1);
    assert_eq!(
        sched.queue_runtime_stats(&QueueId::main_queue(), 0),
        (1, 1, None)
    );
}

fn seed_main_and_night_with_shutdown(sched: &mut MultiQueueScheduler) -> (QueueId, QueueId) {
    let q_main = QueueId::main_queue();
    let q_night = QueueId::new("night").unwrap();
    let _ = sched.upsert_queue(Queue {
        id: q_main.clone(),
        name: "Main".to_owned(),
        max_parallel: 4,
        speed_limit_bps: None,
        enabled: true,
        schedule: None,
        post_action: PostCompleteAction::ShutdownSystem,
    });
    let _ = sched.upsert_queue(Queue {
        id: q_night.clone(),
        name: "Night".to_owned(),
        max_parallel: 2,
        speed_limit_bps: None,
        enabled: true,
        schedule: None,
        post_action: PostCompleteAction::None,
    });
    (q_main, q_night)
}

#[test]
fn post_action_suppressed_by_manual_stop_or_failed_item() {
    let mut sched = MultiQueueScheduler::new(4);
    let (q_main, q_night) = seed_main_and_night_with_shutdown(&mut sched);

    // 1. Manually stopped `"night"` blocks `"main"` countdown.
    let _ = sched.stop_queue(&q_night);
    let d1 = DownloadId::new();
    let _ = sched.submit(d1, &q_main, Priority::Normal, 1_000, false);
    let acts = sched.on_actor_exited_with_disposition(
        d1,
        ActorExitDisposition::Completed,
        2_000,
        2_000,
        false,
    );
    assert!(acts.events.is_empty());
    assert_eq!(sched.queue_runtime_stats(&q_main, 2_000).2, None);

    // 2. Restart `"night"`, then finish `"main"` with 1 Completed + 1 Failed -> suppressed!
    let _ = sched.mark_queue_started(&q_night, 3_000, 3_000, false, false);
    let d_ok = DownloadId::new();
    let d_fail = DownloadId::new();
    let _ = sched.submit(d_ok, &q_main, Priority::Normal, 3_000, false);
    let _ = sched.submit(d_fail, &q_main, Priority::Normal, 3_000, false);
    let _ = sched.on_actor_exited_with_disposition(
        d_ok,
        ActorExitDisposition::Completed,
        4_000,
        4_000,
        false,
    );
    let acts2 = sched.on_actor_exited_with_disposition(
        d_fail,
        ActorExitDisposition::FailedOrAttention,
        5_000,
        5_000,
        false,
    );
    assert!(
        !acts2
            .events
            .iter()
            .any(|e| matches!(e, AppEvent::PostActionCountdown { .. }))
    );
    assert_eq!(sched.queue_runtime_stats(&q_main, 5_000).2, None);
}

#[test]
fn post_action_waits_for_all_queues_idle_and_cancels_on_new_submit() {
    let mut sched = MultiQueueScheduler::new(4);
    let (q_main, q_night) = seed_main_and_night_with_shutdown(&mut sched);

    let d_m = DownloadId::new();
    let d_n = DownloadId::new();
    let _ = sched.submit(d_m, &q_main, Priority::Normal, 6_000, false);
    let _ = sched.submit(d_n, &q_night, Priority::Normal, 6_000, false);
    let mid = sched.on_actor_exited_with_disposition(
        d_m,
        ActorExitDisposition::Completed,
        7_000,
        7_000,
        false,
    );
    assert!(mid.events.is_empty());
    let done = sched.on_actor_exited_with_disposition(
        d_n,
        ActorExitDisposition::Completed,
        8_000,
        8_000,
        false,
    );
    assert!(done.events.iter().any(|e| matches!(
        e,
        AppEvent::PostActionCountdown {
            seconds_remaining: 30,
            ..
        }
    )));
    assert_eq!(sched.queue_runtime_stats(&q_main, 8_000).2, Some(30));

    let d_new = DownloadId::new();
    let (_, submit_evs) = sched.submit(d_new, &q_night, Priority::Normal, 9_000, false);
    assert!(
        submit_evs
            .iter()
            .any(|e| matches!(e, AppEvent::PostActionCancelled { .. }))
    );
    assert_eq!(sched.queue_runtime_stats(&q_main, 9_000).2, None);
}

#[test]
fn schedule_window_promotes_on_exact_start_minute_across_repeated_ticks() {
    let mut sched = MultiQueueScheduler::new(4);
    let q_win = QueueId::new("night-win").unwrap();
    let _ = sched.upsert_queue(Queue {
        id: q_win.clone(),
        name: "Night Window".to_owned(),
        max_parallel: 2,
        speed_limit_bps: None,
        enabled: true,
        schedule: Some(QueueSchedule::daily(22 * 60, 23 * 60).unwrap()),
        post_action: PostCompleteAction::None,
    });
    let id = DownloadId::new();
    assert_eq!(
        sched
            .submit(
                id,
                &q_win,
                Priority::Normal,
                utc_ms(Weekday::Mon, 21, 58),
                false
            )
            .0,
        SubmitDecision::Queued
    );
    assert_eq!(
        sched
            .evaluate_tick(utc_ms(Weekday::Mon, 21, 59), 1_000, false, false)
            .to_promote,
        [] as [DownloadId; 0]
    );
    let at_open = sched.evaluate_tick(utc_ms(Weekday::Mon, 22, 0), 2_000, false, false);
    assert_eq!(at_open.to_promote, vec![id]);
}
