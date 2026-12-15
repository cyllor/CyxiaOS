pub(in super::super) fn retire_child(key: ObjectKey, code: i32) {
    let epoch = key.generation;
    let token = owner_context::registration(actor(epoch)).unwrap_or_else(|_| fatal(BUSINESS_FAULT));
    let _active = owner_context::activate(token).unwrap_or_else(|_| fatal(BUSINESS_FAULT));
    finish(|group| {
        // Closing transfers all finalization to the parent. Check under the
        // metadata guard: the child's context loan can already be returned
        // while its scheduler settlement races the parent's final drain.
        if CUSTODY.closed() || !group.has_child() {
            return;
        }
        group.runtime_select(1, 0);
        group.retire_child(code);
        group.runtime_select(0, 0);
    });
}