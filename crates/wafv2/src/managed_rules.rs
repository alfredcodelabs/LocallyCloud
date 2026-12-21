//! Read-only metadata for the first-party managed rule groups published by AWS WAF.
//! Local Web ACLs cannot reference these groups. Marketplace subscriptions and managed
//! rule configuration, versioning operations, and traffic evaluation are unsupported.

use super::{fields, list_limit, optional_string, Scope, ServiceRequest, WafError};
use serde::Serialize;
use serde_json::{json, Map, Value};

const MAX_NEXT_MARKER_LEN: usize = 256;

#[derive(Serialize)]
#[serde(rename_all = "PascalCase")]
struct Summary {
    vendor_name: &'static str,
    name: &'static str,
    versioning_supported: bool,
    description: &'static str,
}

const AWS_VENDOR: &str = "AWS";

const fn published(
    name: &'static str,
    versioning_supported: bool,
    description: &'static str,
) -> Summary {
    Summary {
        vendor_name: AWS_VENDOR,
        name,
        versioning_supported,
        description,
    }
}

pub(super) fn list(req: &ServiceRequest, body: &Map<String, Value>) -> Result<Value, WafError> {
    fields(body, &["Scope", "Limit", "NextMarker"])?;
    Scope::parse(req, body)?;
    let limit = list_limit(body)?;
    let remaining = match optional_string(body, "NextMarker", MAX_NEXT_MARKER_LEN)? {
        None => AWS_CATALOG,
        Some(marker) if marker.chars().any(|character| !character.is_whitespace()) => AWS_CATALOG
            .iter()
            .position(|summary| summary.name == marker)
            .map(|index| index + 1)
            .filter(|&index| index < AWS_CATALOG.len())
            .map_or(AWS_CATALOG, |index| &AWS_CATALOG[index..]),
        Some(_) => return Err(WafError::invalid()),
    };
    let page = &remaining[..remaining.len().min(limit)];
    let mut response = json!({"ManagedRuleGroups": page});
    if let Some(last) = page.last().filter(|_| page.len() < remaining.len()) {
        response["NextMarker"] = json!(last.name);
    }
    Ok(response)
}

// First-party names, versioning flags, and descriptions from the AWS WAF API.
// REGIONAL and CLOUDFRONT returned the same catalog in us-east-1 on 2026-12-21.
// https://docs.aws.amazon.com/waf/latest/APIReference/API_ListAvailableManagedRuleGroups.html
const AWS_CATALOG: &[Summary] = &[
    published(
        "AWSManagedRulesCommonRuleSet",
        true,
        "Contains rules that are generally applicable to web applications. This provides protection against exploitation of a wide range of vulnerabilities, including those described in OWASP publications.",
    ),
    published(
        "AWSManagedRulesAdminProtectionRuleSet",
        true,
        "Contains rules that allow you to block external access to exposed admin pages. This may be useful if you are running third-party software or would like to reduce the risk of a malicious actor gaining administrative access to your application.",
    ),
    published(
        "AWSManagedRulesKnownBadInputsRuleSet",
        true,
        "Contains rules that allow you to block request patterns that are known to be invalid and are associated with exploitation or discovery of vulnerabilities. This can help reduce the risk of a malicious actor discovering a vulnerable application.",
    ),
    published(
        "AWSManagedRulesSQLiRuleSet",
        true,
        "Contains rules that allow you to block request patterns associated with exploitation of SQL databases, like SQL injection attacks. This can help prevent remote injection of unauthorized queries.",
    ),
    published(
        "AWSManagedRulesLinuxRuleSet",
        true,
        "Contains rules that block request patterns associated with exploitation of vulnerabilities specific to Linux, including LFI attacks. This can help prevent attacks that expose file contents or execute code for which the attacker should not have had access.",
    ),
    published(
        "AWSManagedRulesUnixRuleSet",
        true,
        "Contains rules that block request patterns associated with exploiting vulnerabilities specific to POSIX/POSIX-like OS, including LFI attacks. This can help prevent attacks that expose file contents or execute code for which access should not been allowed.",
    ),
    published(
        "AWSManagedRulesWindowsRuleSet",
        true,
        "Contains rules that block request patterns associated with exploiting vulnerabilities specific to Windows, (e.g., PowerShell commands). This can help prevent exploits that allow attacker to run unauthorized commands or execute malicious code.",
    ),
    published(
        "AWSManagedRulesPHPRuleSet",
        true,
        "Contains rules that block request patterns associated with exploiting vulnerabilities specific to the use of the PHP, including injection of unsafe PHP functions. This can help prevent exploits that allow an attacker to remotely execute code or commands.",
    ),
    published(
        "AWSManagedRulesWordPressRuleSet",
        true,
        "The WordPress Applications group contains rules that block request patterns associated with the exploitation of vulnerabilities specific to WordPress sites.",
    ),
    published(
        "AWSManagedRulesAmazonIpReputationList",
        false,
        "This group contains rules that are based on Amazon threat intelligence. This is useful if you would like to block sources associated with bots or other threats.",
    ),
    published(
        "AWSManagedRulesAnonymousIpList",
        false,
        "This group contains rules that allow you to block requests from services that allow obfuscation of viewer identity. This can include request originating from VPN, proxies, Tor nodes, and hosting providers. This is useful if you want to filter out viewers that may be trying to hide their identity from your application.",
    ),
    published(
        "AWSManagedRulesBotControlRuleSet",
        true,
        "Provides protection against automated bots that can consume excess resources, skew business metrics, cause downtime, or perform malicious activities. Bot Control provides additional visibility through Amazon CloudWatch and generates labels that you can use to control bot traffic to your applications.",
    ),
    published(
        "AWSManagedRulesATPRuleSet",
        true,
        "Provides protection for your login page against stolen credentials, credential stuffing attacks, brute force login attempts, and other anomalous login activities. With account takeover prevention, you can prevent unauthorized access that may lead to fraudulent activities, or inform legitimate users to take a preventive action.",
    ),
    published(
        "AWSManagedRulesACFPRuleSet",
        true,
        "Provides protection against the creation of fraudulent accounts on your site. Fraudulent accounts can be used for activities such as obtaining sign-up bonuses and impersonating legitimate users.",
    ),
    published(
        "AWSManagedRulesAntiDDoSRuleSet",
        true,
        "Provides protection against DDoS attacks targeting the application layer, also known as Layer 7 attacks.",
    ),
    published(
        "AWSManagedRulesAPISecurityRuleSet",
        true,
        "The API Security rule group contains rules that detect JWT attack constructs such as unsigned tokens, key confusion and key identifier injection, and behavioral attacks for object level authorization abuse, enumeration, credential stuffing, and probing of API routes and arguments.",
    ),
    published(
        "AWSManagedRulesAISecurityRuleSet",
        true,
        "The AI Security rule group contains rules that classify LLM, MCP and Agent2Agent traffic, enforce compliance to the MCP and Agent2Agent protocols. It integrates with Amazon Bedrock Guardrails to evaluate content on both the request and the response, helping protect against prompt injection, jailbreak attempts, harmful content and sensitive data disclosure.",
    ),
];
