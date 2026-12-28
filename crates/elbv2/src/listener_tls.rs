use std::sync::Arc;

use locallycloud_core::integration::alb::{AlbCertificateError, AlbCertificates, ALB_TLS_POLICY};
use locallycloud_core::tls::accept_http1;
use serde::{Deserialize, Serialize};
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::time::{timeout, Duration};

use super::{xml, Error, Query, Scope};

const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(5);
const CERTIFICATE_PARAM: &str = "Certificates.member.1.CertificateArn";

#[derive(Clone, Default, Serialize, Deserialize)]
pub(super) enum ListenerProtocol {
    #[default]
    Http,
    Https {
        certificate: String,
    },
}

impl ListenerProtocol {
    pub(super) fn parse(query: &Query) -> Result<Self, Error> {
        match (
            query.required("Protocol")?,
            query.get(CERTIFICATE_PARAM),
            query.get("SslPolicy"),
        ) {
            ("HTTP", None, None) => Ok(Self::Http),
            ("HTTPS", Some(certificate), Some(ALB_TLS_POLICY)) if !certificate.is_empty() => {
                Ok(Self::Https {
                    certificate: certificate.into(),
                })
            }
            ("HTTPS", None, _) => Err(Error::invalid("HTTPS requires a default certificate")),
            ("HTTPS", _, _) => Err(Error::new(
                "SSLPolicyNotFound",
                format!("Only {ALB_TLS_POLICY} is supported"),
            )),
            _ => Err(Error::new(
                "UnsupportedProtocol",
                "Unsupported listener protocol or settings",
            )),
        }
    }

    pub(super) fn extra_params(self) -> impl Iterator<Item = (String, String)> {
        let (name, tls) = match self {
            Self::Http => ("HTTP", None),
            Self::Https { certificate } => (
                "HTTPS",
                Some([
                    (CERTIFICATE_PARAM.into(), certificate),
                    ("SslPolicy".into(), ALB_TLS_POLICY.into()),
                ]),
            ),
        };
        std::iter::once(("Protocol".into(), name.into())).chain(tls.into_iter().flatten())
    }

    pub(super) fn xml(&self) -> String {
        match self {
            Self::Http => "<Protocol>HTTP</Protocol>".into(),
            Self::Https { certificate } => format!(
                "<Protocol>HTTPS</Protocol><Certificates><member><CertificateArn>{}</CertificateArn></member></Certificates><SslPolicy>{ALB_TLS_POLICY}</SslPolicy>",
                xml(certificate)
            ),
        }
    }

    pub(super) fn attach(
        &self,
        provider: Option<&Arc<dyn AlbCertificates>>,
        scope: &Scope,
        listener: &str,
        restoring: bool,
    ) -> Result<Option<CertificateLease>, Error> {
        let Self::Https { certificate } = self else {
            return Ok(None);
        };
        let provider = provider.ok_or_else(Error::internal)?.clone();
        if !restoring {
            provider
                .identity(&scope.0, &scope.1, certificate)
                .map_err(certificate_error)?;
        }
        provider
            .associate(&scope.0, &scope.1, certificate, listener)
            .map_err(certificate_error)?;
        Ok(Some(CertificateLease {
            source: Arc::new(CertificateSource {
                provider,
                scope: scope.clone(),
                certificate: certificate.clone(),
            }),
            listener: listener.into(),
        }))
    }
}

fn certificate_error(error: AlbCertificateError) -> Error {
    match error {
        AlbCertificateError::NotFound => Error::new("CertificateNotFound", "Certificate not found"),
        AlbCertificateError::Unusable => Error::new(
            "UnsupportedCertificate",
            "Certificate cannot be used for TLS",
        ),
        AlbCertificateError::Unavailable => Error::internal(),
    }
}

pub(super) struct CertificateLease {
    pub(super) source: Arc<CertificateSource>,
    listener: String,
}

pub(super) struct CertificateSource {
    provider: Arc<dyn AlbCertificates>,
    scope: Scope,
    certificate: String,
}

impl CertificateSource {
    pub(super) async fn accept<I: AsyncRead + AsyncWrite + Unpin>(
        self: Arc<Self>,
        stream: I,
    ) -> Option<impl AsyncRead + AsyncWrite + Unpin> {
        timeout(HANDSHAKE_TIMEOUT, async {
            let identity = tokio::task::spawn_blocking(move || {
                self.provider
                    .identity(&self.scope.0, &self.scope.1, &self.certificate)
            })
            .await
            .ok()?
            .ok()?;
            accept_http1(stream, identity).await.ok()
        })
        .await
        .ok()
        .flatten()
    }
}

impl Drop for CertificateLease {
    fn drop(&mut self) {
        self.source.provider.release(
            &self.source.scope.0,
            &self.source.scope.1,
            &self.source.certificate,
            &self.listener,
        );
    }
}
