mod elevation;
mod environment;
mod held;
pub mod hooks;

pub fn init_hooks() {
    held::init_hooks();
    hooks::init_hooks();
    elevation::init_hooks();
}
