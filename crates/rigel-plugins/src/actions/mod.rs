pub mod audit;
pub mod cache;
pub mod failover;
pub mod forward;
pub mod rewrite;
pub mod selector;
pub mod sequence;

use rigel_core::PluginRegistry;

pub fn register_all(registry: &mut PluginRegistry) {
    sequence::register(registry);
    forward::register(registry);
    cache::register(registry);
    failover::register(registry);
    selector::register(registry);
    rewrite::register(registry);
    audit::register(registry);
}
