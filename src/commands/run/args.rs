//! Argument shape for `kavrix run`.

use clap::Command;

pub(crate) const SPEC: crate::commands::support::CommandSpec =
    crate::commands::support::CommandSpec {
        name: "run",
        about: "Execute a command with selected credentials injected into its environment only.",
        hidden: false,
        positionals: &[],
        templates: &[crate::commands::support::OptionTemplate::ExecutionRouting],
        options: &[
            crate::commands::support::repeated_value(
                "secret",
                "secret",
                "mapping",
                "Destination variable and credential name (MYSECRET=NAME).",
            ),
            crate::commands::support::repeated_value(
                "environment",
                "environment",
                "name",
                "Apply one project-file environment mapping set.",
            ),
            crate::commands::support::value(
                "config",
                "config",
                "path",
                "Non-secret project configuration file.",
            ),
            crate::commands::support::flag("no-config", "no-config", "Skip project configuration."),
            crate::commands::support::repeated_value(
                "policy",
                "policy",
                "id",
                "Require this stored or project policy for the child.",
            ),
            crate::commands::support::repeated_value(
                "grant",
                "grant",
                "ref",
                "Consume a temporary grant by id or credential name.",
            ),
            crate::commands::support::value(
                "project",
                "project",
                "project",
                "Project id or exact name.",
            ),
            crate::commands::support::flag(
                "confirm",
                "confirm",
                "Explicitly confirm fields whose reveal policy requires confirmation.",
            ),
            crate::commands::support::value(
                "timeout-ms",
                "timeout-ms",
                "milliseconds",
                "Optional execution timeout in milliseconds.",
            ),
            crate::commands::support::value(
                "working-directory",
                "working-directory",
                "directory",
                "One-time child working directory (never persisted, never defaults to the Kavrix process directory).",
            ),
            crate::commands::support::value(
                "run-config",
                "run-config",
                "id-or-name",
                "Execute a saved run configuration for the project (its executable, arguments, environments, and timeout are authoritative).",
            ),
            crate::commands::support::value(
                "on-conflict",
                "on-conflict",
                "mode",
                "Environment conflict behavior: reject or lastWins.",
            ),
            crate::commands::support::flag(
                "dry-run",
                "dry-run",
                "Preview the resolved execution plan without starting a child or writing usage records.",
            ),
            crate::commands::support::value(
                "agent",
                "agent",
                "id",
                "Authenticated agent identity (fails closed until agent authorization exists).",
            ),
            crate::commands::support::flag("json", "json", "Emit machine-readable output."),
        ],
        trailing: Some(crate::commands::support::TrailingSpec::required("child")),
        usage: Some("[options] -- <executable> [args...]"),
    };

/// Builds this command's clap shape for the centralized parser.
///
/// Short options are assigned deliberately and checked against the whole
/// command surface: `-v` vault, `-p` project, and `-e` environment (with
/// `--env` as a hidden long alias). `--profile` intentionally keeps no short
/// option so `-p` can mean project without ambiguity.
pub(crate) fn command() -> Command {
    crate::commands::support::build_command(&SPEC)
        .mut_arg("vault", |arg| arg.short('v'))
        .mut_arg("project", |arg| arg.short('p'))
        .mut_arg("environment", |arg| arg.short('e').alias("env"))
}
