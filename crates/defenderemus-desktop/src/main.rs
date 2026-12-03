use clap::Parser;
use defenderemus::desktop;
use slint::ComponentHandle;
use std::{path::PathBuf, rc::Rc, sync::mpsc, time::Duration};

mod view;
use view::Controller;

#[expect(
    clippy::todo,
    reason = "Slint generates native-component embedding stubs"
)]
mod generated {
    slint::include_modules!();
}
use generated::{AuditBar, Dashboard, Metric, ResultRow};

#[derive(Parser)]
#[command(version, about)]
struct Args {
    /// Report directory used by the CLI. Defaults to ~/.defenderemus.
    #[arg(long, value_name = "DIRECTORY")]
    report_dir: Option<PathBuf>,
}

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let path = desktop::database_path(Args::parse().report_dir)?;
    let ui = Dashboard::new()?;
    ui.set_database_path(path.to_string_lossy().as_ref().into());
    let (sender, updates) = mpsc::channel();
    let controller = Rc::new(Controller::new(path, sender));
    controller.connect(&ui);
    controller.open_database();

    let timer = slint::Timer::default();
    let weak = ui.as_weak();
    timer.start(
        slint::TimerMode::Repeated,
        Duration::from_millis(40),
        move || {
            let Some(ui) = weak.upgrade() else { return };
            while let Ok(message) = updates.try_recv() {
                controller.apply(&ui, message);
            }
        },
    );
    ui.run()?;
    Ok(())
}
