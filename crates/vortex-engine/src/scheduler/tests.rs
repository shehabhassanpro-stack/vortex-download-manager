//! Dedicated unit test suite for [`MultiQueueScheduler`] (`C2-014`, `C2-017`, `C2-018`, `C2-019`, `C2-043`).

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing)]
mod scheduler_unit_tests {
    use vortex_application::AppEvent;
    use vortex_domain::{
        DownloadId, PostCompleteAction, Priority, Queue, QueueId, QueueSchedule, Weekday,
    };

    use super::super::{
        ActorExitDisposition, MultiQueueScheduler, PRIORITY_AGING_INTERVAL_MS, SubmitDecision,
    };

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

    #[test]
    fn global_max_parallel_live_shrink_evicts_lowest_priority_newest_fifo_first() {
        let mut sched = MultiQueueScheduler::new(4);
        let q_a = QueueId::new("qa").unwrap();
        let q_b = QueueId::new("qb").unwrap();
        for qid in [&q_a, &q_b] {
            let _ = sched.upsert_queue(Queue {
                id: qid.clone(),
                name: qid.as_str().to_owned(),
                max_parallel: 2,
                speed_limit_bps: None,
                enabled: true,
                schedule: None,
                post_action: PostCompleteAction::None,
            });
        }
        let d_high = DownloadId::new();
        let d_norm_old = DownloadId::new();
        let d_norm_new = DownloadId::new();
        let d_low = DownloadId::new();
        assert_eq!(
            sched.submit(d_high, &q_a, Priority::High, 1_000, false).0,
            SubmitDecision::StartNow
        );
        assert_eq!(
            sched
                .submit(d_norm_old, &q_a, Priority::Normal, 1_000, false)
                .0,
            SubmitDecision::StartNow
        );
        assert_eq!(
            sched
                .submit(d_norm_new, &q_b, Priority::Normal, 1_000, false)
                .0,
            SubmitDecision::StartNow
        );
        assert_eq!(
            sched.submit(d_low, &q_b, Priority::Low, 1_000, false).0,
            SubmitDecision::StartNow
        );

        // Shrink global concurrency from 4 -> 2: MUST evict `d_low` first, then `d_norm_new`!
        sched.set_global_max_parallel(2);
        let acts = sched.evaluate_tick(2_000, 1_000, false, false);
        assert_eq!(acts.to_pause_and_hold, vec![d_low, d_norm_new]);
    }

    #[test]
    fn move_download_to_queue_preserves_state_and_promotes_freed_slot() {
        let mut sched = MultiQueueScheduler::new(4);
        let q_one = QueueId::new("one").unwrap();
        let q_two = QueueId::new("two").unwrap();
        for qid in [&q_one, &q_two] {
            let _ = sched.upsert_queue(Queue {
                id: qid.clone(),
                name: qid.as_str().to_owned(),
                max_parallel: 1,
                speed_limit_bps: None,
                enabled: true,
                schedule: None,
                post_action: PostCompleteAction::None,
            });
        }
        let d1 = DownloadId::new();
        let d2 = DownloadId::new();
        assert_eq!(
            sched.submit(d1, &q_one, Priority::Normal, 1_000, false).0,
            SubmitDecision::StartNow
        );
        assert_eq!(
            sched.submit(d2, &q_one, Priority::Normal, 1_000, false).0,
            SubmitDecision::Queued
        );

        // Moving active `d1` from `q_one` to `q_two` opens `q_one`'s slot and promotes `d2`!
        let promoted = sched.move_download_to_queue(d1, q_two.clone(), 2_000, false);
        assert_eq!(promoted, vec![d2]);
        assert_eq!(sched.download_queue(d1), Some(&q_two));
        assert_eq!(sched.queue_runtime_stats(&q_one, 0), (1, 0, None));
        assert_eq!(sched.queue_runtime_stats(&q_two, 0), (1, 0, None));
    }

    #[test]
    fn priority_aging_boosts_starved_low_priority_every_5_min_and_resets_on_explicit_set() {
        let mut sched = MultiQueueScheduler::new(1);
        let q_main = QueueId::main_queue();
        let blocker = DownloadId::new();
        let old_low = DownloadId::new();
        let fresh_normal = DownloadId::new();

        assert_eq!(
            sched
                .submit(blocker, &q_main, Priority::High, 1_000, false)
                .0,
            SubmitDecision::StartNow
        );
        assert_eq!(
            sched
                .submit(old_low, &q_main, Priority::Low, 1_000, false)
                .0,
            SubmitDecision::Queued
        );
        // Seed `waiting_since_mono_ms` at t = 0
        let _ = sched.evaluate_tick(1_000, 0, false, false);

        // Advance 10 minutes (2 aging steps: `Low -> High`!) and add a fresh `Normal` download
        assert_eq!(
            sched
                .submit(fresh_normal, &q_main, Priority::Normal, 2_000, false)
                .0,
            SubmitDecision::Queued
        );
        let _ = sched.evaluate_tick(2_000, PRIORITY_AGING_INTERVAL_MS * 2, false, false);

        // Releasing `blocker` MUST promote aged `old_low` (now `High`) BEFORE `fresh_normal`!
        let exit_acts = sched.on_actor_exited_with_disposition(
            blocker,
            ActorExitDisposition::Completed,
            3_000,
            PRIORITY_AGING_INTERVAL_MS * 2,
            false,
        );
        assert_eq!(exit_acts.to_promote, vec![old_low]);

        // Explicit `set_download_priority` resets aging cleanly on `fresh_normal`
        sched.set_download_priority(fresh_normal, Priority::Critical);
        let d_hi = DownloadId::new();
        assert_eq!(
            sched.submit(d_hi, &q_main, Priority::High, 4_000, false).0,
            SubmitDecision::Queued
        );
        let exit_acts2 = sched.on_actor_exited_with_disposition(
            old_low,
            ActorExitDisposition::Completed,
            5_000,
            PRIORITY_AGING_INTERVAL_MS * 2 + 1_000,
            false,
        );
        assert_eq!(exit_acts2.to_promote, vec![fresh_normal]);
    }

    #[test]
    fn remove_download_purges_waiting_entry_and_promotes_next_candidate() {
        let mut sched = MultiQueueScheduler::new(1);
        let q_main = QueueId::main_queue();
        let d1 = DownloadId::new();
        let d2 = DownloadId::new();
        let d3 = DownloadId::new();

        assert_eq!(
            sched.submit(d1, &q_main, Priority::Normal, 1_000, false).0,
            SubmitDecision::StartNow
        );
        assert_eq!(
            sched.submit(d2, &q_main, Priority::High, 1_000, false).0,
            SubmitDecision::Queued
        );
        assert_eq!(
            sched.submit(d3, &q_main, Priority::Normal, 1_000, false).0,
            SubmitDecision::Queued
        );

        // Remove waiting `d2` -> must NOT linger in queue when `d1` exits!
        assert_eq!(
            sched.remove_download(d2, 2_000, false),
            [] as [DownloadId; 0]
        );
        assert!(!sched.is_tracked(d2));
        assert_eq!(sched.queue_runtime_stats(&q_main, 0), (1, 1, None));

        // Removing active `d1` promotes `d3` (skipping purged `d2`)
        let promoted = sched.remove_download(d1, 3_000, false);
        assert_eq!(promoted, vec![d3]);
    }

    #[test]
    fn metered_network_edge_transitions_emit_single_event_and_hold_then_resume() {
        let mut sched = MultiQueueScheduler::new(2);
        let q_main = QueueId::main_queue();
        let d1 = DownloadId::new();
        assert_eq!(
            sched.submit(d1, &q_main, Priority::Normal, 1_000, false).0,
            SubmitDecision::StartNow
        );

        // Baseline unmetered tick records initial state without spurious transition event
        let t0 = sched.evaluate_tick(1_000, 1_000, false, false);
        assert!(t0.events.is_empty());

        // Flip metered = true -> emits MeteredNetworkChanged(true) + pauses active `d1` for hold
        let t1 = sched.evaluate_tick(2_000, 2_000, true, true);
        assert!(
            t1.events
                .iter()
                .any(|e| matches!(e, AppEvent::MeteredNetworkChanged { metered: true }))
        );
        assert_eq!(t1.to_pause_and_hold, vec![d1]);

        // Repeated metered tick emits 0 duplicate events
        let t2 = sched.evaluate_tick(3_000, 3_000, true, true);
        assert!(t2.events.is_empty());

        // Actor exits cleanly into suspended hold
        let exit = sched.on_actor_exited_with_disposition(
            d1,
            ActorExitDisposition::PausedOrCancelled,
            3_500,
            3_500,
            true,
        );
        assert_eq!(exit.to_promote.len(), 0);
        assert_eq!(sched.queue_runtime_stats(&q_main, 3_500), (0, 1, None));

        // Flip metered = false -> emits MeteredNetworkChanged(false) + auto-resumes `d1`!
        let t3 = sched.evaluate_tick(4_000, 4_000, false, false);
        assert!(
            t3.events
                .iter()
                .any(|e| matches!(e, AppEvent::MeteredNetworkChanged { metered: false }))
        );
        assert_eq!(t3.to_promote, vec![d1]);
    }

    #[test]
    fn stop_queue_cancels_all_countdowns_and_drains_waiting_entries() {
        let mut sched = MultiQueueScheduler::new(4);
        let (q_main, q_night) = seed_main_and_night_with_shutdown(&mut sched);
        let d1 = DownloadId::new();
        let _ = sched.submit(d1, &q_main, Priority::Normal, 1_000, false);
        let _ = sched.on_actor_exited_with_disposition(
            d1,
            ActorExitDisposition::Completed,
            2_000,
            2_000,
            false,
        );
        assert_eq!(sched.active_post_action_countdowns(2_000).len(), 1);

        // Manually stopping sibling queue `q_night` cancels `q_main`'s shutdown countdown!
        let (active, waiting, events) = sched.stop_queue(&q_night);
        assert_eq!(active.len(), 0);
        assert_eq!(waiting.len(), 0);
        assert!(events.iter().any(
            |e| matches!(e, AppEvent::PostActionCancelled { queue_id } if *queue_id == q_main)
        ));
        assert_eq!(sched.active_post_action_countdowns(2_000).len(), 0);
    }
}
