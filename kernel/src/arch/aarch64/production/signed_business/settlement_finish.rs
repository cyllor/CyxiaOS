//! Original-CPU finalization after the stopped dispatch has been accounted.
//! No retained request contains a mutable context reference or a scheduler guard.
use super::*;

pub(super) fn finish(
    slot: usize,
    epoch: u64,
    thread: ObjectKey,
    storage: *mut Backing,
    context: &mut user::Context,
    #[cfg(cyxia_business_task_services)] group: &mut Option<&mut task_services::Group>,
    receipt: settlement::Receipt,
) {
    let request = receipt.request;
    let dispatch = request.dispatch;
    let settled = receipt.result;
    let cost = request.cost_ns;
    let finished = receipt.finished_ns;
    // Explicit record table: CPU0 is record 3, never `slot - 1`.
    let Some(index) = settlement::settlement_record_index(slot) else {
        fatal(BUSINESS_FAULT)
    };
    #[cfg(feature = "v0303-group-parallel-trial")]
    if request.origin == settlement::Origin::Parallel {
        let turn = task_services::parallel::Turn {
            state: request.state,
            code: request.code,
            entered: request.entered,
            continued: request.continued,
        };
        #[cfg(all(
            feature = "v0303-native-fork-vm-trial",
            not(feature = "v0303-group-arena-trial"),
            not(feature = "v0303-dynamic-runtime-trial")
        ))]
        if settled.is_err() {
            observe_fork_retirement(
                slot,
                task_services::parallel::fork_observation::Origin::ParallelSettlementFailed,
                settled.err(),
                epoch,
                receipt.observed_epoch,
                finished,
                Some(dispatch),
                Some(cost),
                Some(context),
            );
        }
        let parent = dispatch.thread == self::thread(GROUP_CPU, epoch);
        #[cfg(not(feature = "v0303-group-arena-trial"))]
        task_services::parallel::observe_child_dispatch(
            dispatch.thread,
            slot,
            dispatch.reserved_ns,
            cost,
            finished,
            settled,
            turn.continued,
            turn.entered,
            dispatch.started_ns,
            dispatch.window,
        );
        task_services::parallel::observe(
            dispatch.thread,
            dispatch.reserved_ns,
            cost,
            finished,
            settled.is_ok(),
            turn.continued,
        );
        if settled.is_err() {
            // apply() retained the original child result (if any), latched
            // the independent settlement error and closed group admission
            // under the Scheduler guard. No second 125 request may overwrite
            // an already accepted Exited(code) after the Permit is released.
            return;
        }
        if parent && turn.entered {
            let _ = TURNS[index].fetch_update(Ordering::Release, Ordering::Relaxed, |turns| {
                turns.checked_add(1)
            });
        }
        if turn.state == RunState::Exited {
            #[cfg(not(feature = "v0303-group-arena-trial"))]
            if parent {
                retire(slot, thread, storage, context, group);
            }
            task_services::parallel::retire_child(dispatch.thread, turn.code);
        }

        return;
    }
    #[cfg(cyxia_resident_net)]
    if request.origin == settlement::Origin::Network {
        if settled.is_err() {
            network_worker::close();
            retire(
                slot,
                thread,
                storage,
                context,
                #[cfg(cyxia_business_task_services)]
                group,
            );
        }
        if request.state == RunState::Exited {
            network_worker::retire_owned();
        }
        return;
    }
    let next = request.state;
    let entered = request.entered;
    let failed = request.failed;
    let _cost = cost;
    let _finished_ns = finished;
    #[cfg(cyxia_linux_process)]
    let linux_setup_ns = request.setup_ns;
    #[cfg(cyxia_linux_process)]
    let linux_before_settle_ns = request.before_settle_ns;
    #[cfg(cyxia_linux_process)]
    let linux_continued = request.continued;
    #[cfg(feature = "v0303-dynamic-runtime-trial")]
    let turn_path = request.turn_path;
    #[cfg(feature = "v0303-dynamic-runtime-trial")]
    let wall = request.wall_ns;
    #[cfg(feature = "v0303-dynamic-runtime-trial")]
    let exit_margin = request.exit_margin_ns;
    #[cfg(feature = "v0303-dynamic-runtime-trial")]
    let placement = request.placement;
    #[cfg(any(
        feature = "v0303-dynamic-runtime-trial",
        all(
            feature = "v0303-native-fork-vm-trial",
            not(feature = "v0303-group-arena-trial")
        )
    ))]
    let finished_ns = finished;
    #[cfg(cyxia_file_owner_package)]
    let owner_turn = request.owner_turn;
    #[cfg(cyxia_business_task_services)]
    let child_exit = request.code;
    #[cfg(all(
        feature = "v0303-native-fork-vm-trial",
        not(feature = "v0303-group-arena-trial"),
        not(feature = "v0303-dynamic-runtime-trial")
    ))]
    if let Err(error) = settled {
        observe_fork_retirement(
            slot,
            task_services::parallel::fork_observation::Origin::SettlementFailed,
            Some(error),
            epoch,
            receipt.observed_epoch,
            finished_ns,
            Some(dispatch),
            Some(cost),
            Some(context),
        );
    }
    #[cfg(feature = "v0303-dynamic-runtime-trial")]
    if let Err(error) = settled {
        worker_observation::record_snapshot(
            slot,
            worker_observation::Origin::SettlementFailed,
            Some(error),
            epoch,
            receipt.observed_epoch,
            finished_ns,
            thread,
            dispatch.sequence,
            placement,
            Some(receipt.observation),
        );
        if file_worker_observation::observes(slot) {
            file_worker_observation::record_snapshot(
                slot,
                file_worker_observation::Origin::SettlementFailed,
                Some(error),
                epoch,
                receipt.observed_epoch,
                finished_ns,
                thread,
                Some(file_worker_observation::Turn {
                    dispatch,
                    actual_ns: Some(cost),
                    finished_ns: Some(finished_ns),
                    state: Some(next),
                    entered: Some(entered),
                    failed: Some(failed),
                    timing: Some(file_worker_observation::Timing {
                        setup_cpu_ns: linux_setup_ns,
                        before_settlement_cpu_ns: linux_before_settle_ns,
                        turn_path,
                        wall_budget_ns: wall,
                        exit_margin_ns: exit_margin,
                    }),
                }),
                placement,
                Some(receipt.observation),
                (dispatch.thread == thread).then_some([context.esr, context.far, context.pc]),
                TURNS[index].load(Ordering::Acquire),
            );
        }
    }
    #[cfg(cyxia_file_owner_package)]
    file_owner_budget::observe(slot, dispatch, _cost, _finished_ns, settled.is_ok());
    #[cfg(cyxia_linux_process)]
    if dispatch.thread == thread
        && let Some(group) = group.as_ref()
    {
        group.observe_linux_dispatch(
            dispatch.reserved_ns,
            _cost,
            _finished_ns,
            settled.is_ok(),
            [
                linux_setup_ns,
                linux_before_settle_ns,
                u64::from(linux_continued),
            ],
        );
    }
    if settled.is_err() {
        #[cfg(target_os = "none")]
        {
            let row = &super::GENERAL_BUDGET_RECEIPT_DETAIL[slot];
            for (cell, word) in row.iter().zip([
                request.wall_ns,
                request.exit_margin_ns,
                request.deadline_ns,
                request.cost_ns,
                request.setup_ns,
                request.before_settle_ns,
                u64::from(request.entered),
                u64::from(request.failed),
            ]) {
                cell.store(word, core::sync::atomic::Ordering::Release);
            }
        }
        // Diagnostic only: keep the ScheduleError kind for a later stopped read.
        let code = match settled.err() {
            Some(error) => match error {
                cyxia_prototype::domains::Error::Format => 1,
                cyxia_prototype::domains::Error::Auth => 2,
                cyxia_prototype::domains::Error::Schema => 3,
                cyxia_prototype::domains::Error::Stale => 4,
                cyxia_prototype::domains::Error::Capacity => 5,
                cyxia_prototype::domains::Error::Budget => 6,
                cyxia_prototype::domains::Error::Conflict => 7,
                cyxia_prototype::domains::Error::Expired => 8,
                cyxia_prototype::domains::Error::Unsupported => 9,
                cyxia_prototype::domains::Error::Busy => 10,
                cyxia_prototype::domains::Error::Again => 11,
                cyxia_prototype::domains::Error::NotFound => 12,
                cyxia_prototype::domains::Error::Exists => 13,
                cyxia_prototype::domains::Error::NotDirectory => 14,
                cyxia_prototype::domains::Error::IsDirectory => 15,
                cyxia_prototype::domains::Error::NotEmpty => 16,
                cyxia_prototype::domains::Error::Range => 17,
                cyxia_prototype::domains::Error::Io => 18,
                cyxia_prototype::domains::Error::Overflow => 19,
                cyxia_prototype::domains::Error::NotReady => 20,
                cyxia_prototype::domains::Error::ReadOnly => 21,
            },
            None => 0,
        };
        #[cfg(target_os = "none")]
        super::RETIRE_REASON[slot].store(0x1000 | code, core::sync::atomic::Ordering::Release);
        if slot == 0 {
            // A CPU0 GENERAL root must never enter the parking worker retire.
            retire_cpu0(
                slot,
                thread,
                storage,
                context,
                #[cfg(cyxia_business_task_services)]
                group,
            );
            return;
        }
        // A mobile worker still owns its physical permit through finish.
        // Return it before parking, including on a terminal settlement.
        #[cfg(cyxia_mobile_roots)]
        return retire_common(slot, thread, storage, context);
        #[cfg(not(cyxia_mobile_roots))]
        retire(
            slot,
            thread,
            storage,
            context,
            #[cfg(cyxia_business_task_services)]
            group,
        );
    }
    if entered && !failed && dispatch.thread == thread {
        let _ = TURNS[index].fetch_update(Ordering::Release, Ordering::Relaxed, |turns| {
            turns.checked_add(1)
        });
    }
    if next == RunState::Exited {
        #[cfg(target_os = "none")]
        super::RETIRE_REASON[slot].store(0x2000, core::sync::atomic::Ordering::Release);
        #[cfg(cyxia_file_owner_package)]
        if owner_turn {
            file_owner::retire(slot, epoch);
            return;
        }
        #[cfg(cyxia_business_task_services)]
        if dispatch.thread != thread {
            group
                .as_mut()
                .unwrap_or_else(|| fatal(BUSINESS_FAULT))
                .retire_child(child_exit);
            return;
        }
        #[cfg(all(
            feature = "v0303-native-fork-vm-trial",
            not(feature = "v0303-group-arena-trial"),
            not(feature = "v0303-dynamic-runtime-trial")
        ))]
        {
            use task_services::parallel::fork_observation::Origin;
            observe_fork_retirement(
                slot,
                if failed {
                    Origin::BaseFaulted
                } else {
                    Origin::BaseExited
                },
                None,
                epoch,
                receipt.observed_epoch,
                _finished_ns,
                Some(dispatch),
                Some(_cost),
                Some(context),
            );
        }
        #[cfg(feature = "v0303-dynamic-runtime-trial")]
        if file_worker_observation::observes(slot) {
            let origin = if failed {
                file_worker_observation::Origin::BaseFaulted
            } else {
                file_worker_observation::Origin::BaseExited
            };
            file_worker_observation::record(
                slot,
                origin,
                None,
                epoch,
                receipt.observed_epoch,
                _finished_ns,
                thread,
                Some(file_worker_observation::Turn {
                    dispatch,
                    actual_ns: Some(_cost),
                    finished_ns: Some(_finished_ns),
                    state: Some(next),
                    entered: Some(entered),
                    failed: Some(failed),
                    timing: Some(file_worker_observation::Timing {
                        setup_cpu_ns: linux_setup_ns,
                        before_settlement_cpu_ns: linux_before_settle_ns,
                        turn_path,
                        wall_budget_ns: wall,
                        exit_margin_ns: exit_margin,
                    }),
                }),
                placement,
                None,
                Some([context.esr, context.far, context.pc]),
                TURNS[index].load(Ordering::Acquire),
            );
        }
        if slot == 0 {
            retire_cpu0(
                slot,
                thread,
                storage,
                context,
                #[cfg(cyxia_business_task_services)]
                group,
            );
            return;
        }
        // A mobile worker still owns its physical permit through finish.
        // Return it before parking, including on a terminal settlement.
        #[cfg(cyxia_mobile_roots)]
        return retire_common(slot, thread, storage, context);
        #[cfg(not(cyxia_mobile_roots))]
        retire(
            slot,
            thread,
            storage,
            context,
            #[cfg(cyxia_business_task_services)]
            group,
        );
    }
}
