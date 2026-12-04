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
    // `--service` names the service/group; in the simplified projection it maps
    // to a built-in template id or display name used as a list filter.
    let service_name = matches.get_one::<String>("service").cloned();
    let template_id = service_name.as_ref().and_then(|name| {
        let service = crate::commands::support::credential::service(context).ok()?;
        service
            .list_templates()
            .into_iter()
            .find(|template| {
                template.id == *name || template.display_name.eq_ignore_ascii_case(name)
            })
            .map(|template| template.id)
    });
    if template_id.is_none() && service_name.is_some() {
        return Err(crate::commands::support::credential::credential_error(
            crate::modules::credential::domain::CredentialError::NotFound,
        ));
    }
    crate::commands::support::credential_ops::run_list(matches, invocation, context, template_id)
}
