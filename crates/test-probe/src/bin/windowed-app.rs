//! Fixture application: a windowed program, which gets no console.
#![windows_subsystem = "windows"]

#[path = "../fixture.rs"]
mod fixture;

fn main() {
    fixture::run()
}
