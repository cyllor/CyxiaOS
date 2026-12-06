native_catalog! {
    (Network, 1, "cyxia.virtio.net", 6, Singleton),
    (Block, 2, "cyxia.virtio.block", 8, Singleton),
    (Entropy, 4, "cyxia.virtio.rng", 0, Singleton),
    (Display, 16, "cyxia.virtio.gpu", 16, Singleton),
    (Input, 18, "cyxia.virtio.input", 136, Multiple),
}
