mod held;
pub mod hooks;

pub fn init_hooks() {
    held::init_hooks();
    hooks::init_hooks();
}
