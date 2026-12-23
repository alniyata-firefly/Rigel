pub mod domain;
pub mod ingress;
pub mod response;

use rigel_core::PluginRegistry;

pub fn register_all_rules(registry: &mut PluginRegistry) {
    domain::register(registry);
    ingress::register(registry);
    response::register(registry);
}
