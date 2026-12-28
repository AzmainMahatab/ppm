mod elevation;
mod environment;
mod held;
pub mod hooks;
mod open;
mod shell_execute;
mod startup_info;

pub fn init_hooks() {
    held::init_hooks();
    hooks::init_hooks();
    shell_execute::init_hooks();
    open::init_hooks();
}
