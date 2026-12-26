//! ipcz AcceptIntroduction transfers opposite ends of a fresh browser pair
//! with duplicates of the same link-memory OFD. The native broker validates
//! the two node identities and the memory seals before submitting either half.
use super::{Connection, Errno, HUP, Handle, IN, Kind, OUT, RDHUP, UnixSockets};

#[derive(Clone, Copy, Debug)]
pub struct Introduction {
    pub from: u32,
    pub actor: u32,
    pub peer: u32,
    pub stream: Handle,
    pub side: u8,
    pub memory: u64,
    pub description: u64,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Phase {
    Fresh,
    Offered,
    Accepted,
    Closed,
}

#[derive(Clone, Copy)]
pub(super) struct Pair {
    browser: u32,
    actors: [u32; 2],
    handles: [Handle; 2],
    memory: u64,
    description: u64,
    phase: [Phase; 2],
}

impl Connection {
    pub(super) fn introduction_closed(&self, side: usize) -> bool {
        self.introduction
            .is_some_and(|p| p.phase[side] == Phase::Closed)
    }

    // Original browser references back the native OFDs but confer no I/O
    // permission. Sleeping callers must only wake once both grants commit
    // or one endpoint closes.
    pub(super) fn check_io(&self, owner: u32, side: usize) -> Result<(), Errno> {
        let Some(pair) = self.introduction else {
            return Ok(());
        };
        if owner != pair.actors[side] || pair.phase[side] != Phase::Accepted {
            return Err(Errno::Perm);
        }
        match pair.phase[side ^ 1] {
            Phase::Offered | Phase::Fresh => Err(Errno::Again),
            Phase::Accepted | Phase::Closed => Ok(()),
        }
    }
}

impl UnixSockets {
    fn checked_introduction(
        &self,
        grant: Introduction,
        local: bool,
    ) -> Result<(usize, Pair), Errno> {
        let (index, side) = self.stream(grant.from, grant.stream)?;
        if side != usize::from(grant.side)
            || grant.actor == 0
            || grant.peer == 0
            || (grant.actor == grant.peer) != local
            || [grant.actor, grant.peer].contains(&grant.from)
            || grant.memory == 0
            || grant.description == 0
        {
            return Err(Errno::Perm);
        }
        let (_, peer) = self.pair_peer(grant.from, grant.from, grant.stream)?;
        let connection = self.connections[index].as_ref().ok_or(Errno::Badf)?;
        if connection.previously_used
            || connection
                .incoming
                .iter()
                .any(|q| q.len != 0 || q.marker_count != 0)
            || connection.credentials[0] != connection.credentials[1]
        {
            return Err(Errno::Perm);
        }
        let mut handles = [grant.stream, peer];
        let mut actors = [grant.actor, grant.peer];
        if side == 1 {
            handles.swap(0, 1);
            actors.swap(0, 1);
        }
        let mut pair = match connection.introduction {
            Some(p)
                if p.browser == grant.from
                    && p.actors == actors
                    && p.handles == handles
                    && p.memory == grant.memory
                    && p.description == grant.description
                    && p.phase[side] == Phase::Fresh =>
            {
                p
            }
            Some(_) => return Err(Errno::Perm),
            None => {
                // A pinned node link cannot be reused to introduce a third
                // party, even if the sender has another fd naming its OFD.
                if self
                    .connections
                    .iter()
                    .flatten()
                    .filter_map(|c| c.introduction)
                    .any(|p| p.memory == grant.memory || p.description == grant.description)
                {
                    return Err(Errno::Perm);
                }
                Pair {
                    browser: grant.from,
                    actors,
                    handles,
                    memory: grant.memory,
                    description: grant.description,
                    phase: [Phase::Fresh; 2],
                }
            }
        };
        for (i, &handle) in handles.iter().enumerate() {
            let entry = &self.endpoints[handle.slot()];
            let endpoint = self.live(handle)?;
            let recipient = if pair.phase[i] == Phase::Accepted {
                actors[i]
            } else {
                0
            };
            if endpoint.owner != grant.from
                || endpoint.actor != grant.from
                || entry.broker
                || entry.exec_forwarder != 0
                || entry.exec_holders != [recipient, 0]
            {
                return Err(Errno::Perm);
            }
        }
        pair.phase[side] = Phase::Offered;
        Ok((index, pair))
    }

    /// The descriptor sender holds the same pool borrow from preflight,
    /// through the actual ticket send on a launch socket, until publication.
    pub fn check_introduction(&self, grant: Introduction) -> Result<(), Errno> {
        self.checked_introduction(grant, false).map(|_| ())
    }

    pub fn offer_introduction(&mut self, grant: Introduction) -> Result<(), Errno> {
        self.publish_introduction(grant, false)
    }

    /// A referred thread-local ipcz node belongs to its referrer's process.
    /// Keep the normal cross-process route disjoint, with identical freshness,
    /// description, endpoint, ordering and attachment checks for both routes.
    pub fn check_local_introduction(&self, grant: Introduction) -> Result<(), Errno> {
        self.checked_introduction(grant, true).map(|_| ())
    }

    pub fn offer_local_introduction(&mut self, grant: Introduction) -> Result<(), Errno> {
        self.publish_introduction(grant, true)
    }

    fn publish_introduction(&mut self, grant: Introduction, local: bool) -> Result<(), Errno> {
        let (index, pair) = self.checked_introduction(grant, local)?;
        self.connections[index]
            .as_mut()
            .ok_or(Errno::Badf)?
            .introduction = Some(pair);
        Ok(())
    }

    pub fn accept_introduction(
        &mut self,
        browser: u32,
        actor: u32,
        handle: Handle,
        memory: u64,
        description: u64,
    ) -> Result<(), Errno> {
        let (index, side) = self.stream(browser, handle)?;
        let connection = self.connections[index].as_deref_mut().ok_or(Errno::Badf)?;
        let pair = connection.introduction.as_mut().ok_or(Errno::Perm)?;
        let entry = &mut self.endpoints[handle.slot()];
        if pair.browser != browser
            || pair.actors[side] != actor
            || pair.handles[side] != handle
            || pair.memory != memory
            || pair.description != description
            || pair.phase[side] != Phase::Offered
            || entry.exec_holders != [0; 2]
            || entry.exec_forwarder != 0
            || entry.broker
            || connection.open != [true; 2]
            || connection.read_shutdown != [false; 2]
            || connection.write_shutdown != [false; 2]
        {
            return Err(Errno::Perm);
        }
        pair.phase[side] = Phase::Accepted;
        entry.exec_holders[0] = actor;
        if pair.phase[side ^ 1] == Phase::Accepted {
            self.wake_connection(index, 0, OUT);
            self.wake_connection(index, 1, OUT);
        }
        Ok(())
    }

    pub fn introduction_peer(
        &self,
        browser: u32,
        actor: u32,
        handle: Handle,
    ) -> Result<(u32, Handle), Errno> {
        let (index, side) = self.stream(actor, handle)?;
        let connection = self.connections[index].as_ref().ok_or(Errno::Badf)?;
        let pair = connection.introduction.ok_or(Errno::Perm)?;
        if pair.browser != browser || pair.handles[side] != handle {
            return Err(Errno::Perm);
        }
        connection.check_io(actor, side)?;
        if pair.phase != [Phase::Accepted; 2]
            || connection.open != [true; 2]
            || connection.read_shutdown != [false; 2]
            || connection.write_shutdown != [false; 2]
        {
            return Err(Errno::Notconn);
        }
        let other = pair.handles[side ^ 1];
        let recipient = pair.actors[side ^ 1];
        if self.stream(recipient, other)? != (index, side ^ 1)
            || self.live(other)?.owner != browser
            || self.live(handle)?.owner != browser
        {
            return Err(Errno::Perm);
        }
        Ok((recipient, other))
    }

    /// True for the offered endpoint, even if its receiver is still waiting
    /// for the second side. Only the authenticated browser can query it.
    pub fn introduced(&self, browser: u32, handle: Handle) -> bool {
        self.stream(browser, handle).is_ok_and(|(index, side)| {
            self.connections[index]
                .as_ref()
                .and_then(|c| c.introduction)
                .is_some_and(|p| {
                    p.browser == browser
                        && p.handles[side] == handle
                        && p.phase[side] != Phase::Fresh
                })
        })
    }

    // An active recipient's OFD may outlive its task fd in an ancillary
    // queue. Tear down its logical side at the last task close, keeping the
    // backend slot and generation until the OFD collector releases them.
    pub(super) fn close_introduction(
        &mut self,
        slot: usize,
        owner: u32,
        sink: &mut impl FnMut(crate::ancillary::Ticket),
    ) {
        let entry = &self.endpoints[slot];
        let Some(endpoint) = entry.endpoint.as_deref() else {
            return;
        };
        if owner == 0 || (endpoint.owner != owner && !entry.exec_holders.contains(&owner)) {
            return;
        }
        let Kind::Connected { connection, side } = endpoint.kind else {
            return;
        };
        let Some(c) = self.connections[connection].as_deref_mut() else {
            return;
        };
        let Some(p) = c.introduction.as_mut() else {
            return;
        };
        if p.phase[side] == Phase::Closed {
            return;
        }
        p.phase[side] = Phase::Closed;
        c.read_shutdown[side] = true;
        c.write_shutdown[side] = true;
        c.incoming[side].discard(sink);
        self.wake_connection(connection, side ^ 1, IN | OUT | HUP | RDHUP);
    }
}
