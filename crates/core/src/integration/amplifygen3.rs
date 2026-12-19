//! Resource names shared by Amplify Gen 3 and IAM execution-role trust.

pub const SERVICE: &str = "amplifygen3";
pub const SERVICE_PRINCIPAL: &str = "amplifygen3.amazonaws.com";
pub const MAX_NAME: usize = 40;
pub const APP_PREFIX: &str = "app/";
pub const ENVIRONMENT_SEPARATOR: &str = "/environment/";
pub const PRODUCTION_ENVIRONMENT: &str = "production";
pub const PREVIEW_ENVIRONMENT: &str = "preview";
pub const DEFAULT_PERMISSION_MODE: &str = "SCOPED";
pub const FULL_PERMISSION_MODE: &str = "FULL";
pub const DEFAULT_INSTALL_COMMAND: &str = "npm ci";
pub const DEFAULT_BUILD_COMMAND: &str = "npm run build";
pub const DEFAULT_OUTPUT_DIRECTORY: &str = ".amplify-hosting";

pub fn valid_name(name: &str) -> bool {
    let bytes = name.as_bytes();
    bytes.len() <= MAX_NAME
        && bytes.first().is_some_and(u8::is_ascii_alphanumeric)
        && bytes.last().is_some_and(u8::is_ascii_alphanumeric)
        && bytes
            .iter()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_'))
}

pub fn is_environment_resource(resource: &str) -> bool {
    resource
        .strip_prefix(APP_PREFIX)
        .and_then(|path| path.split_once(ENVIRONMENT_SEPARATOR))
        .is_some_and(|(app, environment)| valid_name(app) && valid_name(environment))
}
