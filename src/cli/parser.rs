//! Centralized CLI parser and canonical leaf-route extraction.

use clap::ArgMatches;

use crate::commands::{CommandRoute, root_command};

/// Parsed executable route and its clap matches.
#[derive(Debug, Clone)]
pub(crate) struct ParsedInvocation {
    route: CommandRoute,
    path: Vec<String>,
    matches: ArgMatches,
}

impl ParsedInvocation {
    pub(crate) fn route(&self) -> CommandRoute {
        self.route
    }

    pub(crate) fn path(&self) -> &[String] {
        &self.path
    }

    pub(crate) fn matches(&self) -> &ArgMatches {
        &self.matches
    }
}

/// Parses process arguments with the one centralized command tree.
pub(crate) fn parse(argv: &[std::ffi::OsString]) -> Result<ParsedInvocation, clap::Error> {
    let matches = root_command().try_get_matches_from(argv.iter().cloned())?;
    let (path, leaf) = leaf_path_and_matches(&matches);
    let route = CommandRoute::resolve(&path).ok_or_else(|| {
        clap::Error::raw(
            clap::error::ErrorKind::InvalidSubcommand,
            format!("unknown command path '{}'", path.join(" ")),
        )
    })?;
    Ok(ParsedInvocation {
        route,
        path,
        matches: leaf.clone(),
    })
}

fn leaf_path_and_matches(matches: &ArgMatches) -> (Vec<String>, &ArgMatches) {
    let mut path = Vec::new();
    let mut current = matches;
    while let Some((name, subcommand)) = current.subcommand() {
        path.push(name.to_owned());
        current = subcommand;
    }
    (path, current)
}

#[cfg(test)]
mod tests {
    use std::ffi::OsString;

    use super::parse;

    fn argv(words: &[&str]) -> Vec<OsString> {
        words.iter().map(OsString::from).collect()
    }

    #[test]
    fn resolves_nested_leaf() {
        let parsed = parse(&argv(&["kavrix", "db", "vault", "list"])).expect("valid route");
        assert_eq!(parsed.path(), ["db", "vault", "list"]);
    }

    #[test]
    fn executable_parent_remains_leaf_without_subcommand() {
        let parsed = parse(&argv(&["kavrix", "doctor"])).expect("valid route");
        assert_eq!(parsed.path(), ["doctor"]);
    }
}
