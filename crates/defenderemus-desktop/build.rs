#![forbid(unsafe_code)]

fn main() {
    let settings = slint_build::CompilerConfiguration::new().with_style("fluent-dark".into());
    slint_build::compile_with_config("ui/window.slint", settings)
        .expect("failed to compile desktop interface");
}
