//! F12 §7.3 / §7.5.3.1: registered fixed-dependency graph validation
//! (candidate). Pure bounded structural check only: no I/O, no allocation,
//! no lock acquisition. Domain IDs are the u16 D01..D15 numbering used by
//! `control_plane` (1..=15).
//!
//! §7.3 registers exactly five fixed prerequisite→consumer edges:
//! D03 cache grant→D04 use, D09 I/O quota→D04 writeback, D05 queue
//! quota→D08 delivery, D05 queue quota→D10 delivery, D13 OPTIONAL
//! cap→D01 weight. Arbitrary extra edges are not allowed. When the
//! prerequisite object is unchanged, dependents reference its current
//! APPLIED legal version instead of declaring an edge, so a declared edge
//! always means the prerequisite itself changes in this plan.
//!
//! §7.5.3.1: dependency sets that must move atomically may never be split.
//! The only multi-edge atomic linkage set is {D05→D08, D05→D10}: the D05
//! queue quota feeds both delivery paths, so a plan that changes D05 must
//! carry both linkage edges together; exactly one of them is a split and
//! is refused. D03→D04, D09→D04 and D13→D01 are independent single-edge
//! dependencies (distinct prerequisites), not one shared atomic set.
//! D14 is a single-action domain and never participates in combined
//! dependencies (§7.3). Independent actions without edges may APPLY
//! independently; an empty edge set is legal.
//!
//! This is the pre-acceptance registration gate only. Dependencies limit
//! new admission; live checks (prerequisite APPLIED, authoritative
//! ownership, real occupancy, failure/UNKNOWN blocking) belong to the
//! in-lock revalidation callback of the publication orchestrator, not here.
//! The registered graph is acyclic by construction (prerequisite domains
//! {3,5,9,13} and consumer domains {1,4,8,10} are disjoint), so no cycle
//! walk is needed.
#![forbid(unsafe_code)]

use crate::control_plane::Error;

/// One registered prerequisite→consumer dependency edge between domains.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Edge {
    pub from_domain: u16,
    pub to_domain: u16,
}

/// The complete fixed-dependency registry (§7.3). Nothing else is legal.
pub const REGISTERED_EDGES: [(u16, u16); 5] = [
    (3, 4),  // D03 cache grant → D04 use
    (9, 4),  // D09 I/O quota → D04 writeback
    (5, 8),  // D05 queue quota → D08 delivery
    (5, 10), // D05 queue quota → D10 delivery
    (13, 1), // D13 OPTIONAL cap → D01 weight
];

/// The only atomic linkage set (§7.5.3.1): both edges must be present
/// together or both absent; a lone member is a split.
const ATOMIC_SET_D05: [(u16, u16); 2] = [(5, 8), (5, 10)];

/// D14 single-action domain: never part of a combined dependency.
const D14: u16 = 14;

/// A plan can declare at most one edge per registered pair.
pub const MAX_EDGES: usize = REGISTERED_EDGES.len();

/// True only for the five registered fixed edges; every other pair
/// (including reversed directions, self-edges and any D14 pair) is false.
pub const fn is_registered(from_domain: u16, to_domain: u16) -> bool {
    let mut i = 0;
    while i < REGISTERED_EDGES.len() {
        let (from, to) = REGISTERED_EDGES[i];
        if from == from_domain && to == to_domain {
            return true;
        }
        i += 1;
    }
    false
}

/// Validate a bounded set of declared dependency edges for one candidate
/// plan. All of the following are refused with `Error::Invalid` before
/// acceptance (nothing is published):
/// - more than `MAX_EDGES` edges (the registry cannot hold more);
/// - any edge touching D14 (single-action domain, no combination);
/// - any unregistered edge (arbitrary edges are not allowed);
/// - duplicate edges (each registered pair at most once);
/// - a split atomic set: exactly one of {D05→D08, D05→D10} present.
///
/// An empty slice is legal: independent actions without dependencies may
/// APPLY independently. Bounded: ≤5 edges, pairwise duplicate scan only,
/// no allocation.
pub fn validate_edges(edges: &[Edge]) -> Result<(), Error> {
    if edges.len() > MAX_EDGES {
        return Err(Error::Invalid);
    }
    let mut d05_links = 0u8;
    for (i, edge) in edges.iter().enumerate() {
        if edge.from_domain == D14 || edge.to_domain == D14 {
            return Err(Error::Invalid);
        }
        if !is_registered(edge.from_domain, edge.to_domain) {
            return Err(Error::Invalid);
        }
        if (edge.from_domain, edge.to_domain) == ATOMIC_SET_D05[0]
            || (edge.from_domain, edge.to_domain) == ATOMIC_SET_D05[1]
        {
            d05_links += 1;
        }
        for earlier in &edges[..i] {
            if earlier == edge {
                return Err(Error::Invalid);
            }
        }
    }
    // Both members together (2) or neither (0) is atomic; exactly one is
    // a split of the D05 queue-quota linkage set.
    if d05_links == 1 {
        return Err(Error::Invalid);
    }
    Ok(())
}

#[cfg(test)]
mod dependency_tests {
    use super::*;

    fn edge(from: u16, to: u16) -> Edge {
        Edge {
            from_domain: from,
            to_domain: to,
        }
    }

    #[test]
    fn registry_is_exactly_the_five_fixed_edges() {
        // Exhaustive bounded sweep over 0..=16 × 0..=16: true iff the pair
        // is one of the five registered edges.
        for from in 0u16..=16 {
            for to in 0u16..=16 {
                let expected = REGISTERED_EDGES.contains(&(from, to));
                assert_eq!(is_registered(from, to), expected, "{from}->{to}");
            }
        }
        assert!(is_registered(3, 4));
        assert!(is_registered(9, 4));
        assert!(is_registered(5, 8));
        assert!(is_registered(5, 10));
        assert!(is_registered(13, 1));
        // Reversed directions and unrelated pairs are not registered.
        assert!(!is_registered(4, 3));
        assert!(!is_registered(4, 9));
        assert!(!is_registered(8, 5));
        assert!(!is_registered(10, 5));
        assert!(!is_registered(1, 13));
        assert!(!is_registered(1, 2));
        assert!(!is_registered(3, 3));
    }

    #[test]
    fn empty_and_full_registered_sets_are_legal() {
        assert_eq!(validate_edges(&[]), Ok(()));
        let full: [Edge; MAX_EDGES] =
            core::array::from_fn(|i| edge(REGISTERED_EDGES[i].0, REGISTERED_EDGES[i].1));
        assert_eq!(validate_edges(&full), Ok(()));
    }

    #[test]
    fn independent_single_edge_dependencies_are_legal() {
        // Distinct prerequisites: each stands alone, no atomic partner.
        assert_eq!(validate_edges(&[edge(3, 4)]), Ok(()));
        assert_eq!(validate_edges(&[edge(9, 4)]), Ok(()));
        assert_eq!(validate_edges(&[edge(13, 1)]), Ok(()));
        // Both D04 prerequisites together remain legal (separate sets).
        assert_eq!(validate_edges(&[edge(3, 4), edge(9, 4)]), Ok(()));
    }

    #[test]
    fn unregistered_edges_are_refused() {
        assert_eq!(validate_edges(&[edge(4, 3)]), Err(Error::Invalid));
        assert_eq!(validate_edges(&[edge(1, 2)]), Err(Error::Invalid));
        assert_eq!(validate_edges(&[edge(3, 8)]), Err(Error::Invalid));
        // An unregistered edge hides even inside an otherwise legal set.
        assert_eq!(
            validate_edges(&[edge(3, 4), edge(9, 4), edge(2, 7)]),
            Err(Error::Invalid)
        );
    }

    #[test]
    fn d14_never_participates_in_combined_dependencies() {
        assert_eq!(validate_edges(&[edge(14, 1)]), Err(Error::Invalid));
        assert_eq!(validate_edges(&[edge(3, 14)]), Err(Error::Invalid));
        assert_eq!(validate_edges(&[edge(14, 14)]), Err(Error::Invalid));
        assert_eq!(
            validate_edges(&[edge(13, 1), edge(14, 4)]),
            Err(Error::Invalid)
        );
    }

    #[test]
    fn d05_atomic_set_must_not_be_split() {
        // Exactly one member of {D05→D08, D05→D10} is a split.
        assert_eq!(validate_edges(&[edge(5, 8)]), Err(Error::Invalid));
        assert_eq!(validate_edges(&[edge(5, 10)]), Err(Error::Invalid));
        assert_eq!(
            validate_edges(&[edge(3, 4), edge(5, 8)]),
            Err(Error::Invalid)
        );
        assert_eq!(
            validate_edges(&[edge(5, 10), edge(13, 1)]),
            Err(Error::Invalid)
        );
        // Both members together are the intact atomic set.
        assert_eq!(validate_edges(&[edge(5, 8), edge(5, 10)]), Ok(()));
        assert_eq!(
            validate_edges(&[edge(3, 4), edge(5, 8), edge(5, 10), edge(13, 1)]),
            Ok(())
        );
    }

    #[test]
    fn duplicate_and_oversized_edge_sets_are_refused() {
        assert_eq!(
            validate_edges(&[edge(3, 4), edge(3, 4)]),
            Err(Error::Invalid)
        );
        assert_eq!(
            validate_edges(&[edge(5, 8), edge(5, 10), edge(5, 8)]),
            Err(Error::Invalid)
        );
        // Six edges cannot all be distinct registered pairs.
        let oversized = [
            edge(3, 4),
            edge(9, 4),
            edge(5, 8),
            edge(5, 10),
            edge(13, 1),
            edge(3, 4),
        ];
        assert_eq!(validate_edges(&oversized), Err(Error::Invalid));
    }
}
