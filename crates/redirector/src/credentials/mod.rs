pub mod hooks;
mod protection;
mod sealed;
pub mod vault;

pub fn init_hooks() {
    hooks::init_hooks();
    protection::init_hooks();
}
