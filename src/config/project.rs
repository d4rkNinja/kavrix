//! Strict non-secret project configuration discovery and parsing.
//!
//! Project files bind routing metadata only. They never contain secret values
//! and never expand command authority.

use std::fmt::Write as _;
use std::io::Write as _;
use std::path::{Path, PathBuf};

use serde_json::Value;

pub(crate) use crate::core::project_config::{
    ProjectConfigError, ProjectConfigSource, ProjectFileConfig,
};

/// File-backed implementation of the inward project-configuration contract.
#[derive(Debug)]
pub(crate) struct FileProjectConfig;

impl ProjectConfigSource for FileProjectConfig {
    fn discover(
        &self,
        cwd: &Path,
        explicit: Option<&str>,
        disabled: bool,
    ) -> Result<Option<(PathBuf, ProjectFileConfig)>, ProjectConfigError> {
        discover_project_config(cwd, explicit, disabled)
    }

    fn write(
        &self,
        path: &Path,
        config: &ProjectFileConfig,
        overwrite: bool,
    ) -> Result<(), ProjectConfigError> {
        write_project_config(path, config, overwrite)
    }
}

fn valid_name(value: &str, max: usize) -> bool {
    !value.is_empty()
        && value.len() <= max
        && value.trim() == value
        && !value.chars().any(char::is_control)
}

fn parse_json(text: &str) -> Result<ProjectFileConfig, ProjectConfigError> {
    let value: Value = serde_json::from_str(text).map_err(|_| ProjectConfigError::Malformed)?;
    let object = value.as_object().ok_or(ProjectConfigError::Malformed)?;
    for key in object.keys() {
        if !matches!(
            key.as_str(),
            "version"
                | "vault"
                | "project"
                | "name"
                | "defaultEnvironment"
                | "default_environment"
                | "environments"
        ) {
            return Err(ProjectConfigError::Malformed);
        }
    }
    if let Some(version) = object.get("version")
        && version.as_u64() != Some(1)
    {
        return Err(ProjectConfigError::Malformed);
    }
    let project = object
        .get("project")
        .or_else(|| object.get("name"))
        .and_then(Value::as_str)
        .ok_or(ProjectConfigError::Malformed)?;
    if let (Some(project), Some(name)) = (object.get("project"), object.get("name"))
        && project != name
    {
        return Err(ProjectConfigError::Malformed);
    }
    let vault = object
        .get("vault")
        .map(|value| value.as_str().ok_or(ProjectConfigError::Malformed))
        .transpose()?
        .map(str::to_owned);
    let default_environment = object
        .get("defaultEnvironment")
        .or_else(|| object.get("default_environment"))
        .and_then(Value::as_str)
        .map(str::to_owned);
    if let (Some(camel), Some(snake)) = (
        object.get("defaultEnvironment"),
        object.get("default_environment"),
    ) && camel != snake
    {
        return Err(ProjectConfigError::Malformed);
    }
    let mut environments = Vec::new();
    if let Some(values) = object.get("environments") {
        match values {
            Value::Array(rows) => {
                for row in rows {
                    match row {
                        Value::String(name) => environments.push(name.clone()),
                        Value::Object(entry) => environments.push(
                            entry
                                .get("name")
                                .and_then(Value::as_str)
                                .ok_or(ProjectConfigError::Malformed)?
                                .to_owned(),
                        ),
                        _ => return Err(ProjectConfigError::Malformed),
                    }
                }
            }
            Value::Object(map) => environments.extend(map.keys().cloned()),
            _ => return Err(ProjectConfigError::Malformed),
        }
    }
    validate(ProjectFileConfig {
        vault,
        project: project.to_owned(),
        default_environment,
        environments,
    })
}

fn scalar(value: &str) -> Result<String, ProjectConfigError> {
    let trimmed = value.trim();
    if trimmed.starts_with('"')
        || trimmed.starts_with('\'')
        || trimmed.contains('#')
        || trimmed.contains('\\')
    {
        return Err(ProjectConfigError::Malformed);
    }
    Ok(trimmed.to_owned())
}

fn parse_yaml_subset(text: &str) -> Result<ProjectFileConfig, ProjectConfigError> {
    let mut project = None;
    let mut vault = None;
    let mut default_environment = None;
    let mut environments = Vec::new();
    let mut saw_environments = false;
    let mut saw_version = false;
    let mut in_environments = false;
    for raw in text.lines() {
        let line = raw.trim_end();
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        if line.starts_with(' ') || line.starts_with('\t') {
            if in_environments && trimmed.starts_with("- ") {
                environments.push(scalar(&trimmed[2..])?);
                continue;
            }
            return Err(ProjectConfigError::Malformed);
        }
        in_environments = false;
        let Some((key, value)) = trimmed.split_once(':') else {
            return Err(ProjectConfigError::Malformed);
        };
        match key.trim() {
            "version" => {
                if saw_version || scalar(value)? != "1" {
                    return Err(ProjectConfigError::Malformed);
                }
                saw_version = true;
            }
            "vault" => {
                let parsed = scalar(value)?;
                if vault.replace(parsed).is_some() {
                    return Err(ProjectConfigError::Malformed);
                }
            }
            "project" | "name" => {
                let parsed = scalar(value)?;
                if project.as_ref().is_some_and(|existing| existing != &parsed) {
                    return Err(ProjectConfigError::Malformed);
                }
                project = Some(parsed);
            }
            "defaultEnvironment" | "default_environment" => {
                let parsed = scalar(value)?;
                if default_environment
                    .as_ref()
                    .is_some_and(|existing| existing != &parsed)
                {
                    return Err(ProjectConfigError::Malformed);
                }
                default_environment = Some(parsed);
            }
            "environments" => {
                if saw_environments {
                    return Err(ProjectConfigError::Malformed);
                }
                saw_environments = true;
                if value.trim().is_empty() {
                    in_environments = true;
                } else if value.trim().starts_with('[') && value.trim().ends_with(']') {
                    for item in value.trim()[1..value.trim().len() - 1].split(',') {
                        if !item.trim().is_empty() {
                            environments.push(scalar(item)?);
                        }
                    }
                } else {
                    return Err(ProjectConfigError::Malformed);
                }
            }
            _ => return Err(ProjectConfigError::Malformed),
        }
    }
    validate(ProjectFileConfig {
        vault,
        project: project.ok_or(ProjectConfigError::Malformed)?,
        default_environment,
        environments,
    })
}

fn validate(config: ProjectFileConfig) -> Result<ProjectFileConfig, ProjectConfigError> {
    if !valid_name(&config.project, 256)
        || config
            .vault
            .as_deref()
            .is_some_and(|value| !valid_name(value, 128))
        || config.environments.len() > 8
        || config
            .environments
            .iter()
            .any(|value| !valid_name(value, 128))
        || config
            .default_environment
            .as_deref()
            .is_some_and(|value| !valid_name(value, 128))
    {
        return Err(ProjectConfigError::Malformed);
    }
    Ok(config)
}

pub(crate) fn parse_project_config(
    path: &Path,
    bytes: &[u8],
) -> Result<ProjectFileConfig, ProjectConfigError> {
    if bytes.len() > 64 * 1024 {
        return Err(ProjectConfigError::Malformed);
    }
    let text = std::str::from_utf8(bytes).map_err(|_| ProjectConfigError::Malformed)?;
    if path
        .extension()
        .is_some_and(|extension| extension == "json")
    {
        parse_json(text)
    } else {
        parse_yaml_subset(text)
    }
}

pub(crate) fn discover_project_config(
    cwd: &Path,
    explicit: Option<&str>,
    disabled: bool,
) -> Result<Option<(PathBuf, ProjectFileConfig)>, ProjectConfigError> {
    if disabled {
        return Ok(None);
    }
    let path = if let Some(explicit) = explicit {
        PathBuf::from(explicit)
    } else {
        let candidates = ["kavrix.yaml", "kavrix.yml", "kavrix.json"]
            .iter()
            .map(|name| cwd.join(name))
            .filter(|path| path.is_file())
            .collect::<Vec<_>>();
        match candidates.len() {
            0 => return Ok(None),
            1 => candidates[0].clone(),
            _ => return Err(ProjectConfigError::Ambiguous),
        }
    };
    let bytes = std::fs::read(&path).map_err(|_| ProjectConfigError::Io)?;
    Ok(Some((path.clone(), parse_project_config(&path, &bytes)?)))
}

/// Renders a strict YAML project file. Values that cannot be represented as
/// plain YAML scalars are rejected rather than silently quoted into a form the
/// strict parser would refuse.
pub(crate) fn render_project_config(
    config: &ProjectFileConfig,
) -> Result<String, ProjectConfigError> {
    let config = validate(config.clone())?;
    let mut output = String::from("version: 1\n");
    if let Some(vault) = &config.vault {
        let _ = writeln!(output, "vault: {}", plain_scalar(vault)?);
    }
    let _ = writeln!(output, "project: {}", plain_scalar(&config.project)?);
    if let Some(environment) = &config.default_environment {
        let _ = writeln!(output, "defaultEnvironment: {}", plain_scalar(environment)?);
    }
    if !config.environments.is_empty() {
        output.push_str("environments:\n");
        for environment in &config.environments {
            let _ = writeln!(output, "  - {}", plain_scalar(environment)?);
        }
    }
    Ok(output)
}

fn plain_scalar(value: &str) -> Result<&str, ProjectConfigError> {
    let unsafe_value = value.is_empty()
        || value.starts_with([
            ' ', '"', '\'', '-', '?', ':', '#', '&', '*', '!', '|', '>', '@', '`',
        ])
        || value.ends_with(' ')
        || value
            .chars()
            .any(|character| matches!(character, '#' | ':' | '\\' | '\n' | '\r' | '\t'));
    if unsafe_value {
        return Err(ProjectConfigError::Malformed);
    }
    Ok(value)
}

/// Writes a new project configuration file. Existing files are only replaced
/// with explicit authorization, and symlinks or non-regular files are refused.
pub(crate) fn write_project_config(
    path: &Path,
    config: &ProjectFileConfig,
    overwrite: bool,
) -> Result<(), ProjectConfigError> {
    let rendered = render_project_config(config)?;
    match std::fs::symlink_metadata(path) {
        Ok(metadata) => {
            if !metadata.file_type().is_file() || metadata.file_type().is_symlink() {
                return Err(ProjectConfigError::Io);
            }
            if !overwrite {
                return Err(ProjectConfigError::Exists);
            }
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
        Err(_) => return Err(ProjectConfigError::Io),
    }
    let mut options = std::fs::OpenOptions::new();
    options.write(true).create(true).truncate(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt as _;
        options.mode(0o600);
    }
    let mut file = options.open(path).map_err(|_| ProjectConfigError::Io)?;
    file.write_all(rendered.as_bytes())
        .map_err(|_| ProjectConfigError::Io)
}

#[cfg(test)]
mod tests {
    use super::{
        ProjectConfigError, ProjectFileConfig, parse_project_config, parse_yaml_subset,
        write_project_config,
    };
    use std::path::{Path, PathBuf};

    #[test]
    fn yaml_subset_parses_project_and_environments() {
        let parsed = parse_yaml_subset(
            "version: 1\nvault: work\nproject: demo\ndefaultEnvironment: dev\nenvironments:\n  - dev\n  - prod\n",
        )
        .unwrap();
        assert_eq!(parsed.vault.as_deref(), Some("work"));
        assert_eq!(parsed.project, "demo");
        assert_eq!(parsed.environments, vec!["dev", "prod"]);
    }

    #[test]
    fn yaml_subset_rejects_unknown_or_conflicting_properties() {
        assert_eq!(
            parse_yaml_subset("project: demo\nunknown: value\n").unwrap_err(),
            ProjectConfigError::Malformed
        );
        assert_eq!(
            parse_yaml_subset("project: demo\nname: other\n").unwrap_err(),
            ProjectConfigError::Malformed
        );
        assert_eq!(
            parse_yaml_subset("version: 2\nproject: demo\n").unwrap_err(),
            ProjectConfigError::Malformed
        );
        assert_eq!(
            parse_yaml_subset(
                "project: demo\ndefaultEnvironment: dev\ndefault_environment: prod\n"
            )
            .unwrap_err(),
            ProjectConfigError::Malformed
        );
    }

    #[test]
    fn json_config_is_strict_and_supports_vault_binding() {
        let parsed = parse_project_config(
            Path::new("kavrix.json"),
            br#"{"version":1,"vault":"work","project":"demo","defaultEnvironment":"dev","environments":["dev"]}"#,
        )
        .unwrap();
        assert_eq!(parsed.vault.as_deref(), Some("work"));
        assert_eq!(
            parse_project_config(
                Path::new("kavrix.json"),
                br#"{"project":"demo","unknown":true}"#,
            )
            .unwrap_err(),
            ProjectConfigError::Malformed
        );
    }

    #[test]
    fn rendered_project_config_round_trips_and_refuses_overwrite() {
        let dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("target")
            .join("kavrix-test-tmp")
            .join(format!("project-config-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("kavrix.yaml");
        let _ = std::fs::remove_file(&path);
        let config = ProjectFileConfig {
            vault: Some("work".into()),
            project: "demo".into(),
            default_environment: Some("dev".into()),
            environments: vec!["dev".into(), "customer-demo".into()],
        };
        write_project_config(&path, &config, false).unwrap();
        assert_eq!(
            write_project_config(&path, &config, false),
            Err(ProjectConfigError::Exists)
        );
        let bytes = std::fs::read(&path).unwrap();
        assert_eq!(parse_project_config(&path, &bytes).unwrap(), config);
        write_project_config(&path, &config, true).unwrap();
        let _ = std::fs::remove_dir_all(&dir);
    }
}
