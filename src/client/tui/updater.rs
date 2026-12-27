//! Looks for a newer release and downloads it, on threads of their own.

use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::mpsc::{Receiver, TryRecvError, channel};

use crate::update::{Release, Source, Staged};

/// Opens the way to the releases: through the SOCKS5 proxy at an address, or
/// directly.
pub type Find = Arc<dyn Fn(Option<SocketAddr>) -> Result<Source, String> + Send + Sync>;

pub struct Updater {
    find: Find,
    /// Where the program was at the start. By now it may have been replaced.
    pub exe: Result<PathBuf, String>,
    state: State,
    pub newer: Option<Release>,
}

enum State {
    Idle,
    /// The flag tells whether somebody waits for the answer.
    Looking(Receiver<Result<Option<Release>, String>>, bool),
    Fetching(Receiver<Result<Staged, String>>),
}

pub enum Answer {
    /// Found or not, and whether somebody asked.
    Looked(Result<(), String>, bool),
    Fetched(Result<Staged, String>),
}

/// Runs `task` on a thread and returns where its result arrives.
fn start<T: Send + 'static>(task: impl FnOnce() -> T + Send + 'static) -> Receiver<T> {
    let (send, answer) = channel();
    std::thread::spawn(move || {
        // Nobody waits for it any more when the program ends.
        let _ = send.send(task());
    });
    answer
}

fn arrived<T>(answer: &Receiver<Result<T, String>>) -> Option<Result<T, String>> {
    match answer.try_recv() {
        Ok(result) => Some(result),
        Err(TryRecvError::Empty) => None,
        Err(TryRecvError::Disconnected) => Some(Err("it was given up".into())),
    }
}

impl Updater {
    pub fn new(find: Find, exe: Result<PathBuf, String>) -> Self {
        Updater {
            find,
            exe,
            state: State::Idle,
            newer: None,
        }
    }

    pub fn busy(&self) -> bool {
        !matches!(self.state, State::Idle)
    }

    pub fn fetching(&self) -> bool {
        matches!(self.state, State::Fetching(_))
    }

    pub fn look(&mut self, socks: Option<SocketAddr>, asked: bool) {
        match &mut self.state {
            State::Idle => {
                let find = Arc::clone(&self.find);
                let look = move || {
                    crate::util::utility_thread();
                    find(socks)?.newest()
                };
                self.state = State::Looking(start(look), asked);
            }
            State::Looking(_, waiting) => *waiting |= asked,
            State::Fetching(_) => {}
        }
    }

    /// Downloads the release that was found.
    pub fn fetch(&mut self, socks: Option<SocketAddr>) -> Result<(), String> {
        let exe = self.exe.clone()?;
        if let (Some(release), false) = (self.newer.clone(), self.fetching()) {
            let find = Arc::clone(&self.find);
            self.state = State::Fetching(start(move || find(socks)?.stage(&release, &exe)));
        }
        Ok(())
    }

    /// What came of it, once it is there.
    pub fn poll(&mut self) -> Option<Answer> {
        let answer = match &self.state {
            State::Idle => return None,
            State::Looking(answer, asked) => {
                let (found, asked) = (arrived(answer)?, *asked);
                Answer::Looked(found.map(|found| self.newer = found), asked)
            }
            State::Fetching(answer) => Answer::Fetched(arrived(answer)?),
        };
        self.state = State::Idle;
        Some(answer)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::util::tests::is_utility;

    #[test]
    fn a_look_for_updates_is_the_work_of_a_utility_thread() {
        let (send, looked) = channel();
        let find = move |_| {
            send.send(is_utility()).unwrap();
            Err("no network".into())
        };
        Updater::new(Arc::new(find), Err(String::new())).look(None, false);
        assert!(looked.recv().unwrap());
    }
}
