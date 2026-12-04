//! Execution adapter.

use clap::ArgMatches;

use crate::core::context::AppContext;
use crate::core::contracts::{CommandInvocation, CommandOutcome};
use crate::core::errors::AppError;

pub(crate) fn execute(
    matches: &ArgMatches,
    invocation: &CommandInvocation,
    context: &AppContext,
) -> Result<CommandOutcome, AppError> {
    // `--service` names the service/group; the simplified projection resolves it
    // to a built-in template id or display name.
    let service_name = matches
        .get_one::<String>("service")
        .cloned()
        .ok_or_else(|| crate::core::errors::AppError::usage("a --service name is required"))?;
    let engine = crate::commands::support::credential::service(context)?;
    let template_id = engine
        .list_templates()
        .into_iter()
        .find(|template| {
            template.id == service_name || template.display_name.eq_ignore_ascii_case(&service_name)
        })
        .map(|template| template.id)
        .ok_or_else(|| {
            crate::commands::support::credential::credential_error(
                crate::modules::credential::domain::CredentialError::NotFound,
            )
        })?;
    let title = matches
        .get_one::<String>("title")
        .map(String::as_str)
        .unwrap_or_default()
        .to_owned();
    crate::commands::support::credential_ops::run_create(
        matches,
        invocation,
        context,
        Some(title),
        Some(template_id),
    )
}
