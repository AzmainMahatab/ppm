mod elevation;
mod environment;
mod held;
pub mod hooks;
mod startup_info;

pub fn init_hooks() {
    held::init_hooks();
    hooks::init_hooks();
    elevation::init_hooks();
}
