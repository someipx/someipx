use super::*;
#[test]
fn saturated_business_workers_leave_control_results_and_loss_runnable() {
    const CHILD: &str = "SX_CALLBACK_ISOLATION_CHILD";
    if std::env::var_os(CHILD).is_none() {
        assert!(std::process::Command::new(std::env::current_exe().unwrap()).args(["--exact", "engine::application::isolation_tests::saturated_business_workers_leave_control_results_and_loss_runnable"]).env(CHILD, "1").status().unwrap().success());
        return;
    }
    let pools = SdkPools::new(WorkerCounts::validate(1, 2, 4).unwrap()).unwrap();
    let gate = Arc::new((Mutex::new(false), Condvar::new()));
    let business = &pools.business;
    let (tx, rx) = std::sync::mpsc::channel();
    for serial in 1..=4 {
        let gate = gate.clone();
        let tx = tx.clone();
        business.enqueue(serial, business.reserve_incoming(256).unwrap(), move || {
            tx.send(()).unwrap();
            let mut open = gate.0.lock().unwrap();
            while !*open {
                open = gate.1.wait(open).unwrap();
            }
        });
    }
    for _ in 0..4 {
        rx.recv_timeout(Duration::from_secs(2)).unwrap();
    }
    pools.start_subscriptions().unwrap();
    let (tx, rx) = std::sync::mpsc::channel();
    for (lane, pool) in [
        &pools.discovery,
        &pools.subscriptions,
        &pools.results,
        &pools.diagnostics,
    ]
    .into_iter()
    .enumerate()
    {
        let tx = tx.clone();
        pool.enqueue(lane, pool.reserve(256).unwrap(), move || {
            tx.send(lane).unwrap();
        });
    }
    let results: Vec<_> = (0..4)
        .map(|_| rx.recv_timeout(Duration::from_secs(1)))
        .collect();
    *gate.0.lock().unwrap() = true;
    gate.1.notify_all();
    assert!(results.iter().all(Result::is_ok));
    pools.shutdown();
}
