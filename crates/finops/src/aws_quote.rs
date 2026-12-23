//! Billing quantities shared by the local catalog and AWS Pricing Calculator.
use crate::catalog::Rate;
use serde::Serialize;
use std::collections::BTreeMap;

pub(crate) const MAX_LINES: usize = 500;
pub(crate) const PUBLIC_RATES: &str = "BEFORE_DISCOUNTS";

pub(crate) struct Charge<'a> {
    pub rate: &'a Rate,
    pub amount: f64,
}

pub(crate) struct UsageQuote<'a> {
    pub primary: Charge<'a>,
    pub secondary: Option<Charge<'a>>,
    pub priced_requests: u64,
}

impl<'a> UsageQuote<'a> {
    pub fn priced(rate: &'a Rate, amount: f64, priced_requests: u64) -> Self {
        Self {
            primary: Charge { rate, amount },
            secondary: None,
            priced_requests,
        }
    }

    pub fn charges(&self) -> impl Iterator<Item = &Charge<'a>> {
        std::iter::once(&self.primary).chain(self.secondary.iter())
    }

    pub fn usd(&self) -> f64 {
        self.charges().map(|line| line.rate.usd * line.amount).sum()
    }
}

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize)]
#[serde(rename_all = "camelCase")]
struct Product<'a> {
    service_code: &'a str,
    usage_type: &'a str,
    operation: &'a str,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct Line<'a> {
    #[serde(flatten)]
    product: Product<'a>,
    amount: f64,
    key: String,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct Request<'a> {
    rate_type: &'static str,
    usage: Vec<Line<'a>>,
}

#[derive(Default)]
pub(crate) struct QuoteLines<'a>(BTreeMap<Product<'a>, f64>);

impl<'a> QuoteLines<'a> {
    pub fn add(&mut self, region: &str, rate: &'a Rate, amount: f64) {
        if amount <= 0.0 || !amount.is_finite() {
            return;
        }
        let product = Product {
            service_code: &rate.service_code,
            usage_type: rate.calculator_usage_type(region),
            operation: &rate.operation,
        };
        *self.0.entry(product).or_default() += amount;
    }

    pub fn batches(self) -> Vec<Request<'a>> {
        let mut lines = self.0.into_iter().enumerate();
        let mut batches = Vec::new();
        loop {
            let usage: Vec<_> = lines
                .by_ref()
                .take(MAX_LINES)
                .map(|(index, (product, amount))| Line {
                    product,
                    amount,
                    key: index.to_string(),
                })
                .collect();
            if usage.is_empty() {
                return batches;
            }
            batches.push(Request {
                rate_type: PUBLIC_RATES,
                usage,
            });
        }
    }
}
