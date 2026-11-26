//! Resolve dependency names before effects; ownership storage serializes their reservations.
use super::*;
use crate::model::StackLinks;

pub(super) fn links(
    template: &Template,
    parameters: &BTreeMap<String, String>,
    region: &str,
    account: &str,
    name: &str,
) -> Result<StackLinks, CfnError> {
    let conditions = template.evaluate_conditions(region, account, parameters)?;
    let active = template.active_resources(&conditions)?;
    let outputs = template.active_outputs(&conditions, &active)?;
    let empty = BTreeMap::new();
    let ctx = ResolveCtx {
        template: Some(template),
        exports: None,
        region,
        account,
        stack_name: name,
        partition: "aws",
        resources: &empty,
        parameters,
        conditions: &conditions,
    };
    let mut result = StackLinks::default();
    for (_, _, export) in &outputs {
        if let Some(export) = export {
            let name = resolve(export, &ctx)?
                .as_str()
                .filter(|value| !value.is_empty())
                .map(str::to_owned)
                .ok_or_else(|| {
                    CfnError::Validation(
                        "Export name must resolve to a nonempty string without resource references"
                            .into(),
                    )
                })?;
            if !result.exports.insert(name) {
                return Err(CfnError::Validation("Export names must be unique".into()));
            }
        }
    }
    let mut pending = active
        .iter()
        .map(|decl| &decl.properties)
        .chain(outputs.iter().map(|(_, value, _)| value))
        .collect::<Vec<_>>();
    while let Some(value) = pending.pop() {
        match value {
            Value::Object(map) if map.len() == 1 && map.contains_key("Fn::ImportValue") => {
                let name=resolve(&map["Fn::ImportValue"],&ctx)?.as_str().filter(|name|!name.is_empty()).map(str::to_owned)
                    .ok_or_else(|| CfnError::Validation("ImportValue name must resolve to a nonempty string without resource references".into()))?;
                result.imports.insert(name);
            }
            Value::Object(map) if map.len() == 1 && map.contains_key("Fn::If") => {
                let args = map["Fn::If"]
                    .as_array()
                    .filter(|args| args.len() == 3)
                    .ok_or_else(|| CfnError::Validation("Invalid Fn::If".into()))?;
                let enabled = args[0]
                    .as_str()
                    .and_then(|name| conditions.get(name))
                    .ok_or_else(|| CfnError::Validation("Invalid Fn::If condition".into()))?;
                pending.push(&args[if *enabled { 1 } else { 2 }]);
            }
            Value::Object(map) => pending.extend(map.values()),
            Value::Array(values) => pending.extend(values),
            _ => {}
        }
    }
    Ok(result)
}

impl CfnHandler {
    pub(super) fn list_exports(
        &self,
        q: &Query,
        region: &str,
        account: &str,
    ) -> Result<String, CfnError> {
        let entries =
            self.store
                .export_details(account, region)
                .into_iter()
                .map(|(name, (value, stack))| {
                    (
                        name.clone(),
                        format!(
                            "<member>{}{}{}</member>",
                            text_el("Name", &name),
                            text_el("Value", &value),
                            text_el("ExportingStackId", &stack)
                        ),
                    )
                });
        pagination::page(q, account, region, "ListExports", "", entries, "Exports")
    }
    pub(super) fn list_imports(
        &self,
        q: &Query,
        region: &str,
        account: &str,
    ) -> Result<String, CfnError> {
        let name = q
            .get("ExportName")
            .ok_or_else(|| CfnError::Validation("ExportName is required".into()))?;
        if !self
            .store
            .export_values(account, region)
            .contains_key(&name)
        {
            return Err(CfnError::Validation(format!(
                "Export {name} does not exist"
            )));
        }
        let entries = self
            .store
            .importers(account, region, &name)
            .into_iter()
            .map(|stack| (stack.clone(), text_el("member", &stack)));
        pagination::page(q, account, region, "ListImports", &name, entries, "Imports")
    }
}
