//! Gives the fixture application `demanding-app` the manifest its purpose needs.

fn main() {
    println!("cargo::rerun-if-changed=build.rs");
    for argument in [
        "/MANIFEST:EMBED",
        "/MANIFESTUAC:level='requireAdministrator' uiAccess='false'",
    ] {
        println!("cargo::rustc-link-arg-bin=demanding-app={argument}");
    }
}
