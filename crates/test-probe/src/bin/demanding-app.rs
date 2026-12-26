//! Fixture application: a console program whose manifest demands administrator rights (`build.rs`).

#[path = "../fixture.rs"]
mod fixture;

fn main() {
    fixture::run()
}
