pub(in super::super) fn retirement_complete(epoch: u64) {
    #[cfg(feature = "v0303-group-arena-trial")]
    { let _ = epoch; return; }
    #[cfg(not(feature = "v0303-group-arena-trial"))]
    {
    let token = owner_context::registration(actor(epoch)).unwrap_or_else(|_| fatal(BUSINESS_FAULT));
    let _active = owner_context::activate(token).unwrap_or_else(|_| fatal(BUSINESS_FAULT));
    #[cfg(any(not(feature = "v0303-native-fork-vm-trial"), feature = "v0303-dynamic-runtime-trial"))]
    {
        if !retirement_settled(epoch) { fatal(BUSINESS_FAULT); }
        finish(|group| {
            group.runtime_legacy_publish_retirement();
            group.finish_linux_retirement();
        });
        return;
    }
    #[cfg(all(feature = "v0303-native-fork-vm-trial", not(feature = "v0303-group-arena-trial"), not(feature = "v0303-dynamic-runtime-trial")))]
    if retirement_requested(epoch) {
        if !retirement_settled(epoch) { fatal(BUSINESS_FAULT); }
        finish(|group| {
            group.runtime_fork_publish_retirement();
            group.finish_linux_retirement();
        });
        return;
    }
    #[cfg(all(feature = "v0303-native-fork-vm-trial", not(feature = "v0303-group-arena-trial"), not(feature = "v0303-dynamic-runtime-trial")))]
    fork_retirement::finish_owner_drain(epoch);
    finish(|group| group.finish_linux_retirement());
    }
}