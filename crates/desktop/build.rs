//! Gives the program its icon and version details. The manifest comes with gpui.

fn main() -> std::io::Result<()> {
    println!("cargo:rerun-if-changed=assets/ppm.ico");
    winresource::WindowsResource::new()
        // Why 1: gpui takes the window's icon from the resource of this number.
        .set_icon_with_id("assets/ppm.ico", "1")
        .set("ProductName", "ppm")
        .set("FileDescription", "ppm")
        .compile()
}
