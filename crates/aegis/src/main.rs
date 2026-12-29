use std::collections::VecDeque;
use std::sync::atomic::{AtomicBool, Ordering};

use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::sync::Mutex as AsyncMutex;
use tokio::sync::{Notify, watch};

struct Queue {
    buf: Mutex<VecDeque<String>>,
    notify: Notify,
    closed: AtomicBool,
}

impl Queue {
    fn new() -> Arc<Self> {
        Arc::new(Self {
            buf: Mutex::new(VecDeque::new()),
            notify: Notify::new(),
            closed: AtomicBool::new(false),
        })
    }
    fn put(&self, item: String) -> bool {
        let mut buf = self.buf.lock().unwrap();
        if self.closed.load(Ordering::Acquire) {
            return false;
        }
        buf.push_back(item);
        drop(buf);
        self.notify.notify_one();
        true
    }

    fn shutdown(&self) {
        {
            let _buf = self.buf.lock().unwrap();
            self.closed.store(true, Ordering::Release);
        }
        self.notify.notify_waiters();
    }
    async fn get(&self) -> Option<String> {
        loop {
            let notified = self.notify.notified();
            tokio::pin!(notified);
            notified.as_mut().enable();

            let item = {
                let mut buf = self.buf.lock().unwrap();
                let closed = self.closed.load(Ordering::Acquire);
                if closed {
                    return None;
                }

                let item = buf.pop_back();
                item
            };
            if let Some(item) = item {
                return Some(item);
            };
            notified.await;
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq)]
enum ConnectionState {
    Disconnected,
    Connecting,
    Connected,
    ShuttingDown,
}

#[derive(Debug, Clone)]

struct SharedState {
    tx: watch::Sender<ConnectionState>,
    rx: Arc<AsyncMutex<watch::Receiver<ConnectionState>>>,
}

impl SharedState {
    fn new() -> Self {
        let (tx, rx) = watch::channel(ConnectionState::Connecting);
        Self {
            tx: tx,
            rx: Arc::new(AsyncMutex::new(rx)),
        }
    }

    async fn next_change(&self) -> Option<ConnectionState> {
        let mut rx = self.rx.lock().await;

        rx.changed().await.ok();

        Some(*rx.borrow_and_update())
    }

    fn update(&self, new: ConnectionState) {
        self.tx.send_replace(new);
    }
}

#[tokio::main]
async fn main() {
    let state = SharedState::new();
    let state_clone = state.clone();
    let monitor = tokio::spawn(async move {
        while let Some(state) = state_clone.next_change().await {
            println!("State changed: {state:?}");

            if state == ConnectionState::ShuttingDown {
                break;
            }
        }
    });
    state.update(ConnectionState::Connecting);

    tokio::time::sleep(Duration::from_millis(100)).await;

    state.update(ConnectionState::Connected);
    tokio::time::sleep(Duration::from_millis(100)).await;

    state.update(ConnectionState::Disconnected);
    tokio::time::sleep(Duration::from_millis(100)).await;

    state.update(ConnectionState::ShuttingDown);
    tokio::time::sleep(Duration::from_millis(100)).await;

    monitor.await.unwrap();

    let queue = Queue::new();

    let mut workers = Vec::new();

    for id in 0..3 {
        let q = queue.clone();

        let worker = tokio::spawn(async move {
            while let Some(item) = q.get().await {
                println!("Worker {id} processed: {item}");

                tokio::time::sleep(Duration::from_millis(100)).await;
            }

            println!("Worker {id} stopped");
        });

        workers.push(worker);
    }

    for i in 0..10 {
        queue.put(format!("Packet {i}"));
    }

    tokio::time::sleep(Duration::from_millis(500)).await;

    queue.shutdown();

    for worker in workers {
        worker.await.unwrap();
    }
}
