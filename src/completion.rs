//! `astrawl completion`: the script which lets a shell complete commands.

use std::io::{self, Write};

use astrawl::BoxError;
use clap_complete::Shell;

#[derive(clap::Args)]
#[command(after_help = "Examples:
  zsh   astrawl completion zsh > ~/.zfunc/_astrawl   (~/.zfunc listed in $fpath)
  bash  source <(astrawl completion bash)
  fish  astrawl completion fish > ~/.config/fish/completions/astrawl.fish")]
pub(crate) struct Args {
    /// Shell the script is for
    shell: Shell,
}

/// Prints the completion script of `command`, the whole command line.
///
/// Names which only the collector knows, such as those of targets, are not completed.
pub(crate) fn run(args: Args, mut command: clap::Command) -> Result<(), BoxError> {
    // Written at once, as the generator panics if the reader goes away.
    let mut script = Vec::new();
    clap_complete::generate(args.shell, &mut command, "astrawl", &mut script);
    io::stdout().write_all(&script)?;
    Ok(())
}
