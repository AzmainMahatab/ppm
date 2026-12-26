pub mod hooks;
mod key_storage;
mod keys;
mod protection;
mod sealed;
pub mod vault;

pub fn init_hooks() {
    hooks::init_hooks();
    protection::init_hooks();
    key_storage::init_hooks();
}
