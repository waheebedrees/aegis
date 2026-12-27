use std::{
    collections::VecDeque,
    sync::{Arc, atomic::AtomicUsize},
    time::Duration,
};

use rustls::lock::Mutex;
use tokio::sync::{Notify, Semaphore, watch};

// 1. tokio::sync::mpsc (Multi-Producer, Single-Consumer)
// 2. tokio::sync::watch (Single-Producer, Multi-Consumer State)

struct SharedQueue {
    buff: Mutex<VecDeque<String>>,
    notify: Notify,
}

#[tokio::main]
async fn main() {
    use tokio::sync::mpsc;

    let (tx, mut rx) = mpsc::channel::<String>(32); // bounded → backpressure

    for i in 0..3 {
        let tx = tx.clone();
        tokio::spawn(async move {
            tx.send(format!("{i}")).await.unwrap();
        });
    }

    for i in 3..9 {
        let tx = tx.clone();

        tokio::spawn(async move {
            tx.send(format!("{i}")).await.unwrap();
        });
    }
    drop(tx);

    while let Some(job) = rx.recv().await {
        println!("{job}")
    }

    let (tx, rx) = watch::channel(false);

    for id in 0..2 {
        let mut rx = rx.clone();

        tokio::spawn(async move {
            loop {
                if rx.changed().await.is_err() {
                    break;
                }
                let in_maintenance = *rx.borrow_and_update();
                println!("Worker {} sees maintenance_mode = {}", id, in_maintenance);

                if in_maintenance {
                    println!("Worker {} pausing operations...", id);
                }
            }
        });
    }

    tokio::time::sleep(Duration::from_millis(100)).await;
    println!(">>> Admin flips maintenance mode ON");

    tx.send(true).unwrap();

    tokio::time::sleep(Duration::from_millis(100)).await;
    println!(">>> Admin flips maintenance mode OFF");
    tx.send(false).unwrap();
    tokio::time::sleep(Duration::from_millis(100)).await;

    let sem = Arc::new(Semaphore::new(3));

    let mut handles = vec![];

    for task_id in 0..10 {
        let _sem = sem.clone();
        let handle = tokio::spawn(async move {
            println!("task {} waitting for a permit ...", task_id);

            let _perm = _sem.acquire().await.unwrap();

            println!(" -> Task {} GOT A PERMIT! doing heavy work...", task_id);

            tokio::time::sleep(Duration::from_millis(500)).await;
            println!("<-- Task {} FINISHED. Releasing permit.", task_id);
        });

        handles.push(handle);
    }

    for h in handles {
        h.await.unwrap();
    }

    let q = Arc::new(SharedQueue {
        notify: Notify::new(),
        buff: Mutex::new(VecDeque::new()),
    });

    let consumer = q.clone();
    tokio::spawn(async move {
        // 1. Wait for the doorbell to ring:
        consumer.notify.notified().await;

        let mut items = Vec::new();
        {
            let mut lock: std::sync::MutexGuard<'_, VecDeque<String>> =
                consumer.buff.lock().unwrap();
            while let Some(item) = lock.pop_front() {
                items.push(item);
            }
        }

        for item in items {
            println!("consumer processed: {}", item);
        }
    });

    tokio::time::sleep(Duration::from_millis(50)).await;

    {
        let mut lock = q.buff.lock().unwrap();
        lock.push_back("Packet A".into());
        lock.push_back("Packet B".into());
        lock.push_back("Packet C".into());
    }

    q.notify.notify_one();

    tokio::time::sleep(Duration::from_millis(50)).await;
}
