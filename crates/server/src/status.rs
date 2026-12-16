pub use locallycloud_core::status::*;

/// The built-in dashboard page, polling `/_locallycloud/status`.
#[cfg(test)]
pub const DASHBOARD_HTML: &str = include_str!("dashboard.html");
#[cfg(test)]
pub const DASHBOARD_JS: &str = include_str!("dashboard.js");
#[cfg(test)]
pub const DASHBOARD_I18N: &str = include_str!("dashboard-i18n.js");
#[cfg(test)]
pub const DASHBOARD_CSS: &str = include_str!("dashboard.css");

#[cfg(test)]
mod tests {
    use super::*;
    use locallycloud_core::registry::ServiceRegistry;

    #[test]
    fn registered_services_reference_unique_embedded_symbols() {
        let sprite = include_str!("icons/sprite.svg");
        for entry in ServiceRegistry::with_known_services().statuses() {
            let name = entry.name.as_str();
            let symbol = service_icon(name).unwrap_or_else(|| panic!("missing icon for {name}"));
            assert_eq!(
                sprite.matches(&format!(r#"<symbol id="{symbol}""#)).count(),
                1,
                "{name} must resolve to exactly one icon"
            );
        }
    }

    #[test]
    fn dashboard_html_is_embedded() {
        assert!(DASHBOARD_HTML.contains("locallycloud"));
        assert!(DASHBOARD_HTML.contains("/_locallycloud/dashboard.js"));
        assert!(DASHBOARD_HTML.contains("/_locallycloud/dashboard.css"));
        assert!(!DASHBOARD_HTML.contains("<style>"));
        assert!(DASHBOARD_CSS.contains(".brand-logo"));
        assert!(DASHBOARD_HTML.contains("/_locallycloud/brand/icon.svg"));
        assert!(DASHBOARD_JS.contains("/_locallycloud/status"));
    }
}
