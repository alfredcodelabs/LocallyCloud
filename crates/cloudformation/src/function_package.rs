use crate::error::CfnError;
use serde_json::Value;

#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum FunctionPackage {
    Zip,
    Image,
}

impl FunctionPackage {
    pub(crate) fn parse(properties: &Value) -> Result<Self, CfnError> {
        match properties.get("PackageType") {
            None => Ok(Self::Zip),
            Some(Value::String(value)) if value == "Zip" => Ok(Self::Zip),
            Some(Value::String(value)) if value == "Image" => Ok(Self::Image),
            Some(_) => Err(CfnError::Validation(
                "Lambda PackageType must be Zip or Image".into(),
            )),
        }
    }
}
