//! Async task executor with semaphore-gated parallelism.

use std::collections::HashSet;
use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;

use anyhow::Result;
use tokio::sync::Semaphore;

use super::dag::TaskGraph;
use crate::utils::tui::{TaskId, TaskRenderer, TaskStatus};

/// Runs tasks from a `TaskGraph` with bounded parallelism.
pub struct TaskScheduler {
    graph: TaskGraph,
    renderer: Arc<TaskRenderer>,
    max_parallel: usize,
}

impl TaskScheduler {
    pub fn new(graph: TaskGraph, renderer: Arc<TaskRenderer>, max_parallel: usize) -> Self {
        Self {
            graph,
            renderer,
            max_parallel: max_parallel.max(1),
        }
    }

    /// Execute all tasks in the graph, respecting dependencies and the
    /// concurrency limit.
    ///
    /// `spawn_task` is called for each ready task — it should return a future
    /// that performs the actual work (e.g. running `ExtBuildCommand::execute`).
    pub async fn run<F>(&mut self, spawn_task: F) -> Result<()>
    where
        F: Fn(TaskId) -> Pin<Box<dyn Future<Output = Result<()>> + Send>> + Send + Sync + 'static,
    {
        // Every task gets a renderer entry before it can start. The TTY
        // renderer registers them up front with these same labels; the
        // fallback passthrough renderer the commands hand over when there is
        // no TTY does not, and `set_error` / `set_status` keep nothing for a
        // task the renderer has never seen, so a failure printed "<id> failed"
        // with no reason behind it. `register_task` is idempotent, so a
        // renderer that already holds the task keeps its entry and its order.
        for id in self.graph.all_pending() {
            self.renderer.register_task(id.clone(), id.to_string());
        }

        let semaphore = Arc::new(Semaphore::new(self.max_parallel));
        let spawn_task = Arc::new(spawn_task);
        let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel::<(TaskId, Result<()>)>();

        // Track which tasks are currently in flight so we don't spawn them twice.
        let mut in_flight: HashSet<TaskId> = HashSet::new();
        let mut interrupted = false;
        let mut failed_ids: Vec<String> = Vec::new();

        loop {
            // Don't spawn new tasks if interrupted — just drain in-flight.
            if !interrupted {
                // Spawn all ready tasks that aren't already in flight.
                let ready = self.graph.ready_tasks();
                for task_id in ready {
                    if in_flight.contains(&task_id) {
                        continue;
                    }
                    in_flight.insert(task_id.clone());

                    let permit = semaphore.clone().acquire_owned().await.unwrap();
                    let tx = tx.clone();
                    let renderer = self.renderer.clone();
                    let spawn_task = spawn_task.clone();
                    let id = task_id.clone();

                    renderer.set_status(&id, TaskStatus::Running);

                    tokio::spawn(async move {
                        // Run the work in its own task so a panic surfaces as a
                        // JoinError here instead of silently skipping the send
                        // below, which would leave the scheduler waiting forever.
                        let work_id = id.clone();
                        let result =
                            match tokio::spawn(async move { spawn_task(work_id).await }).await {
                                Ok(result) => result,
                                Err(e) => {
                                    Err(anyhow::anyhow!("task {id} panicked or was cancelled: {e}"))
                                }
                            };
                        drop(permit); // release semaphore slot
                        let _ = tx.send((id, result));
                        drop(renderer); // prevent ref from keeping renderer alive
                    });
                }
            }

            // If nothing is in flight and nothing is remaining, we're done.
            if in_flight.is_empty() {
                break;
            }

            // Wait for the next task to finish OR Ctrl-C.
            tokio::select! {
                result = rx.recv() => {
                    if let Some((id, result)) = result {
                        in_flight.remove(&id);

                        match result {
                            Ok(()) => {
                                self.renderer.set_status(&id, TaskStatus::Success);
                                self.graph.mark_complete(&id);
                            }
                            Err(e) => {
                                self.renderer.set_error(&id, format!("{e:#}"));
                                self.renderer.set_status(&id, TaskStatus::Failed);
                                self.graph.mark_failed(&id);
                                failed_ids.push(id.to_string());

                                // Mark tasks blocked by this failure as skipped.
                                for blocked in self.graph.blocked_by_failure() {
                                    self.renderer.set_status(&blocked, TaskStatus::Skipped);
                                }
                            }
                        }
                    } else {
                        // Channel closed unexpectedly — all senders dropped.
                        break;
                    }
                }
                _ = tokio::signal::ctrl_c(), if !interrupted => {
                    interrupted = true;
                    // Mark all pending (not yet started) tasks as skipped.
                    for task in self.graph.all_pending() {
                        self.renderer.set_status(&task, TaskStatus::Skipped);
                    }
                    // In-flight tasks will be killed by their own ctrl_c handlers
                    // in execute_container_command_with_tui. We just wait for them
                    // to report back.
                }
            }
        }

        if interrupted {
            Err(anyhow::anyhow!("Interrupted"))
        } else if self.graph.has_failures() {
            Err(anyhow::anyhow!(
                "One or more tasks failed: {}",
                failed_ids.join(", ")
            ))
        } else {
            Ok(())
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A command's error must reach the renderer the scheduler was given,
    /// whether or not the caller registered the tasks on it. The fallback
    /// renderer used when there is no TTY arrives empty; without
    /// registration the error was dropped and the output said only
    /// "<id> failed".
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_failing_task_keeps_its_error_on_an_unregistered_renderer() {
        let id = TaskId::ExtBuild("foo".to_string());
        let mut graph = TaskGraph::new();
        graph.add_task(id.clone(), vec![]);
        let renderer = Arc::new(TaskRenderer::new(true));
        let mut scheduler = TaskScheduler::new(graph, renderer.clone(), 1);

        let result = scheduler
            .run(|_| Box::pin(async { Err(anyhow::anyhow!("no package database")) }))
            .await;

        assert!(result.is_err());
        let (status, error) = renderer.get_task_state(&id).expect("task registered");
        assert_eq!(status, TaskStatus::Failed);
        assert_eq!(error.as_deref(), Some("no package database"));
    }

    /// A task that panics never reaches its result send. The run must treat
    /// that as a failure naming the task, in bounded time, rather than
    /// waiting forever on a channel the scheduler itself keeps open. The
    /// timeout only turns a regression into a failure instead of a hang.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_panicking_task_fails_the_run_naming_it() {
        let ok1 = TaskId::ExtBuild("fine-one".to_string());
        let bad = TaskId::ExtBuild("explodes".to_string());
        let ok2 = TaskId::ExtBuild("fine-two".to_string());
        let mut graph = TaskGraph::new();
        graph.add_task(ok1.clone(), vec![]);
        graph.add_task(bad.clone(), vec![]);
        graph.add_task(ok2.clone(), vec![]);
        let renderer = Arc::new(TaskRenderer::new(true));
        let mut scheduler = TaskScheduler::new(graph, renderer.clone(), 2);

        let panicking = bad.clone();
        let outcome = tokio::time::timeout(
            std::time::Duration::from_secs(5),
            scheduler.run(move |id| {
                let panicking = panicking.clone();
                Box::pin(async move {
                    if id == panicking {
                        panic!("boom");
                    }
                    Ok(())
                })
            }),
        )
        .await
        .expect("scheduler hung on a panicked task");

        let err = outcome.expect_err("a panicked task must fail the run");
        assert!(
            format!("{err:#}").contains(&bad.to_string()),
            "error should name the panicked task, got: {err:#}"
        );
        let (status, _) = renderer.get_task_state(&bad).expect("task registered");
        assert_eq!(status, TaskStatus::Failed);
    }
}
