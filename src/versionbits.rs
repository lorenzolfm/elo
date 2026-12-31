const TOP_MASK: u32 = 0xe000_0000;
const TOP_BITS: u32 = 0x2000_0000;

pub(crate) const PERIOD_BLOCKS_MAX: usize = 2016;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Schedule {
    AlwaysActive,
    Signalled {
        start_time: i64,
        timeout: i64,
        activation_height_min: usize,
    },
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Deployment {
    pub(crate) name: &'static str,
    pub(crate) bit: u8,
    pub(crate) period: std::num::NonZeroUsize,
    pub(crate) threshold: usize,
    pub(crate) schedule: Schedule,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum State {
    Defined,
    Started,
    LockedIn,
    Active,
    Failed,
}

impl State {
    pub(crate) fn name(self) -> &'static str {
        match self {
            State::Defined => "defined",
            State::Started => "started",
            State::LockedIn => "locked_in",
            State::Active => "active",
            State::Failed => "failed",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Goal {
    pub(crate) threshold: usize,
    pub(crate) possible: bool,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Signalling {
    pub(crate) blocks: Vec<bool>,
    pub(crate) goal: Option<Goal>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Status {
    pub(crate) state: State,
    pub(crate) since: usize,
    pub(crate) state_next: State,
    pub(crate) active_since: Option<usize>,
    pub(crate) signalling: Option<Signalling>,
}

pub(crate) trait Headers {
    fn version(&self, height: usize) -> i32;
    fn median_time_past(&self, height: usize) -> u32;
}

#[derive(Clone, Copy)]
struct Reached {
    state: State,
    since: usize,
}

impl Deployment {
    fn is_signalled_by(&self, version: i32) -> bool {
        assert!(self.bit < 29);
        let version = version.cast_unsigned();
        version & TOP_MASK == TOP_BITS && (version >> self.bit) & 1 == 1
    }

    fn reached(&self, headers: &impl Headers, height: usize) -> Reached {
        let period = self.period.get();
        assert!(period <= PERIOD_BLOCKS_MAX);
        assert!(self.threshold <= period);
        let Schedule::Signalled {
            start_time,
            timeout,
            activation_height_min,
        } = self.schedule
        else {
            return Reached {
                state: State::Active,
                since: 0,
            };
        };
        let mut reached = Reached {
            state: State::Defined,
            since: 0,
        };
        for period_start in (period..=height).step_by(period) {
            let last = period_start - 1;
            let median_time_past = || i64::from(headers.median_time_past(last));
            let state = match reached.state {
                State::Defined if median_time_past() >= start_time => State::Started,
                State::Started => {
                    let signals_count = (period_start - period..period_start)
                        .filter(|&height| self.is_signalled_by(headers.version(height)))
                        .count();
                    if signals_count >= self.threshold {
                        State::LockedIn
                    } else if median_time_past() >= timeout {
                        State::Failed
                    } else {
                        State::Started
                    }
                }
                State::LockedIn if period_start >= activation_height_min => State::Active,
                State::Active | State::Failed => break,
                state @ (State::Defined | State::LockedIn) => state,
            };
            if state != reached.state {
                reached = Reached {
                    state,
                    since: period_start,
                };
            }
        }
        assert!(reached.since <= height);
        assert_eq!(reached.since % period, 0);
        reached
    }

    fn signalling(&self, headers: &impl Headers, height: usize, state: State) -> Signalling {
        let period = self.period.get();
        let blocks: Vec<bool> = (height - height % period..=height)
            .map(|height| self.is_signalled_by(headers.version(height)))
            .collect();
        assert!(!blocks.is_empty());
        assert!(blocks.len() <= period);
        let missed_count = blocks.iter().filter(|signalled| !**signalled).count();
        let goal = (state == State::Started).then_some(Goal {
            threshold: self.threshold,
            possible: missed_count <= period - self.threshold,
        });
        Signalling { blocks, goal }
    }

    pub(crate) fn status(&self, headers: &impl Headers, height: usize) -> Status {
        let Reached { state, since } = self.reached(headers, height);
        let next = self.reached(headers, height + 1);
        let active_since = match (state, next.state) {
            (State::Active, _) => Some(since),
            (_, State::Active) => Some(height + 1),
            _ => None,
        };
        let signalling = matches!(state, State::Started | State::LockedIn)
            .then(|| self.signalling(headers, height, state));
        Status {
            state,
            since,
            state_next: next.state,
            active_since,
            signalling,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{Deployment, Goal, Headers, Schedule, State};

    const PERIOD: usize = 4;
    const SIGNAL: i32 = 0x2000_0002;

    struct Chain(fn(usize) -> i32);

    impl Headers for Chain {
        fn version(&self, height: usize) -> i32 {
            (self.0)(height)
        }

        fn median_time_past(&self, height: usize) -> u32 {
            u32::try_from(height).unwrap()
        }
    }

    fn deployment(start_time: i64, timeout: i64, activation_height_min: usize) -> Deployment {
        Deployment {
            name: "test",
            bit: 1,
            period: std::num::NonZeroUsize::new(PERIOD).unwrap(),
            threshold: 3,
            schedule: Schedule::Signalled {
                start_time,
                timeout,
                activation_height_min,
            },
        }
    }

    fn states(deployment: &Deployment, chain: &Chain, heights: usize) -> Vec<(State, usize)> {
        (0..heights)
            .step_by(PERIOD)
            .map(|height| {
                let status = deployment.status(chain, height);
                for inside in height..height + PERIOD {
                    let same = deployment.status(chain, inside);
                    assert_eq!((same.state, same.since), (status.state, status.since));
                }
                let last = deployment.status(chain, height + PERIOD - 1);
                let after = deployment.status(chain, height + PERIOD);
                assert_eq!(last.state_next, after.state);
                (status.state, status.since)
            })
            .collect()
    }

    #[test]
    fn a_signalled_deployment_starts_locks_in_and_waits_for_the_activation_height() {
        let chain = Chain(|height| if height % 4 == 0 { 0x2000_0000 } else { SIGNAL });
        assert_eq!(
            states(&deployment(7, 100, 20), &chain, 28),
            [
                (State::Defined, 0),
                (State::Defined, 0),
                (State::Started, 8),
                (State::LockedIn, 12),
                (State::LockedIn, 12),
                (State::Active, 20),
                (State::Active, 20),
            ]
        );
        let before = deployment(7, 100, 20).status(&chain, 18);
        assert_eq!(before.active_since, None);
        let last = deployment(7, 100, 20).status(&chain, 19);
        assert_eq!((last.state, last.active_since), (State::LockedIn, Some(20)));
        let active = deployment(7, 100, 20).status(&chain, 25);
        assert_eq!(active.active_since, Some(20));
        assert_eq!(active.signalling, None);
    }

    #[test]
    fn a_deployment_starts_by_the_median_time_of_the_last_block_of_a_period() {
        let chain = Chain(|_| 0);
        for (start_time, since) in [(3, 4), (4, 8), (7, 8), (8, 12)] {
            let status = deployment(start_time, 100, 0).status(&chain, 12);
            assert_eq!((status.state, status.since), (State::Started, since));
        }
    }

    #[test]
    fn a_deployment_with_few_signals_fails_at_the_timeout() {
        for chain in [
            Chain(|_| 0x2000_0000),
            Chain(|_| 0x0000_0002),
            Chain(|_| 0x6000_0002),
        ] {
            assert_eq!(
                states(&deployment(0, 11, 0), &chain, 20),
                [
                    (State::Defined, 0),
                    (State::Started, 4),
                    (State::Started, 4),
                    (State::Failed, 12),
                    (State::Failed, 12),
                ]
            );
        }
        let two_of_three = Chain(|height| if height % 4 < 2 { SIGNAL } else { 0 });
        let failed = deployment(0, 11, 0).status(&two_of_three, 12);
        assert_eq!(failed.state, State::Failed);
    }

    #[test]
    fn signalling_covers_the_blocks_of_the_period_up_to_the_height() {
        let chain = Chain(|height| if height % 4 == 1 { SIGNAL } else { 0 });
        let deployment = deployment(0, 100, 0);
        assert_eq!(deployment.status(&chain, 3).signalling, None);
        let signalling = |height| deployment.status(&chain, height).signalling.unwrap();
        let possible = Goal {
            threshold: 3,
            possible: true,
        };
        assert_eq!(signalling(4).blocks, [false]);
        assert_eq!(signalling(4).goal, Some(possible));
        assert_eq!(signalling(5).blocks, [false, true]);
        assert_eq!(signalling(5).goal, Some(possible));
        assert_eq!(signalling(6).blocks, [false, true, false]);
        assert!(!signalling(6).goal.unwrap().possible);
        let locked_in = deployment.status(&Chain(|_| SIGNAL), 9);
        assert_eq!(locked_in.state, State::LockedIn);
        let signalling = locked_in.signalling.unwrap();
        assert_eq!((signalling.blocks, signalling.goal), (vec![true; 2], None));
    }
}
