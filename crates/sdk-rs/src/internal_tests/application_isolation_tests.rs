use super::*;
#[test]
fn saturated_business_workers_leave_control_results_and_loss_runnable() {
    const CHILD: &str = "SX_CALLBACK_ISOLATION_CHILD";
    if std::env::var_os(CHILD).is_none() {
        assert!(std::process::Command::new(std::env::current_exe().unwrap()).args(["--exact", "engine::application::isolation_tests::saturated_business_workers_leave_control_results_and_loss_runnable"]).env(CHILD, "1").status().unwrap().success());
        return;
    }
    let pools = SdkPools::new(WorkerCounts::validate(1, 2, 4, 2).unwrap(), None).unwrap();
    let gate = Arc::new((Mutex::new(false), Condvar::new()));
    let business = &pools.business;
    let (tx, rx) = std::sync::mpsc::channel();
    for serial in 1..=4 {
        let gate = gate.clone();
        let tx = tx.clone();
        business.enqueue(serial, business.reserve_incoming(256).unwrap(), move || {
            tx.send(()).unwrap();
            let mut open = gate.0.lock();
            while !*open {
                gate.1.wait(&mut open);
            }
        });
    }
    for _ in 0..4 {
        rx.recv_timeout(Duration::from_secs(2)).unwrap();
    }
    pools.start_subscriptions().unwrap();
    let (tx, rx) = std::sync::mpsc::channel();
    for (lane, pool) in [&pools.discovery, &pools.subscriptions, &pools.results]
        .into_iter()
        .enumerate()
    {
        let tx = tx.clone();
        pool.enqueue(lane, pool.reserve(256).unwrap(), move || {
            tx.send(lane).unwrap();
        });
    }
    let tx_loss = tx.clone();
    pools.control_threads.enqueue_bypass(move || {
        tx_loss.send(3).unwrap();
    });
    let pub_queue = PublicationQueue::new();
    let (shutdown_tx, _shutdown_rx) = tokio::sync::watch::channel(false);
    let tx_pub = tx.clone();
    let pub_res = pub_queue.reserve(64).unwrap();
    let publish = pub_queue
        .enqueue_reserved(
            &pools,
            &shutdown_tx,
            pub_res,
            Publish::new(pools.results.reserve(1).unwrap(), pools.results.clone()),
            async move {
                tx_pub.send(4).unwrap();
                Ok(())
            },
        )
        .unwrap();
    publish.wait_blocking(Duration::from_secs(1)).unwrap();
    let results: Vec<_> = (0..5)
        .map(|_| rx.recv_timeout(Duration::from_secs(1)))
        .collect();
    *gate.0.lock() = true;
    gate.1.notify_all();
    assert!(results.iter().all(Result::is_ok));
    pools.shutdown();
}
