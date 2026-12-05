/// The caller supplies one scratch word per request. Ordered producers need
/// no scratch writes. For arbitrary opaque IDs, sorting the scratch preserves
/// the frozen request order and gives a bounded O(n log n) duplicate check.
pub(super) fn has_duplicate<T>(
    requests: &[T],
    scratch: &mut [u64],
    id: impl Fn(&T) -> u64,
) -> bool {
    if requests.windows(2).all(|pair| id(&pair[0]) < id(&pair[1])) {
        return false;
    }
    let ids = &mut scratch[..requests.len()];
    for (slot, request) in ids.iter_mut().zip(requests) {
        *slot = id(request);
    }
    ids.sort_unstable();
    ids.windows(2).any(|pair| pair[0] == pair[1])
}
